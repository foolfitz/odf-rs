//! Computed-style projection for text and presentation documents.
//!
//! Read-only. Projects a document's `content.xml` + `styles.xml` into an ordered
//! node outline, with a flattened computed style and per-property provenance
//! attached to each node. Style resolution follows the node's own style →
//! the `style:parent-style-name` chain → the family's `style:default-style`,
//! with closer links in the chain overriding more distant ones.
//!
//! Addresses and style names are constrained to shapes that the consumer
//! (`style_operations`) can accept; anything else fails closed.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use xot::{Node, Xot};

use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::limits::ExecutionControl;
use crate::xml::preflight_xml;

mod tables;
pub use tables::{
    AnchorCell, CoveredCell, GridPosition, MAX_TABLE_GRID_POSITIONS, MissingCell, TableCell,
    TableColumn, TableGrid, TableParent, TableRow, TextTables, read_text_tables,
};

const OFFICE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const STYLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:style:1.0";
const TEXT_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";
const TABLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:table:1.0";
const DRAW_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0";

/// Excerpt length limit (characters, not bytes).
const EXCERPT_CHARS: usize = 80;
/// Address depth limit, aligned with the request schema's `paragraphPath` (0..=15 `/`s).
const MAX_ADDRESS_DEPTH: usize = 16;
/// Per-segment numeric limit for an address, aligned with `paragraphPath`'s `[0-9]{1,4}`.
const MAX_ADDRESS_SEGMENT: usize = 9999;
/// Style chain length limit, aligned with the response schema's `level` upper bound.
const MAX_CHAIN_LEVEL: usize = 64;
/// Style family used by paragraph and heading nodes, and by drawing shapes'
/// `draw:text-style-name` inheritance layer.
const PARAGRAPH_FAMILY: &str = "paragraph";

fn projection_error(code: &str) -> PackageError {
    PackageError::new(Diagnostic::error(code))
}

/// ODF standard namespace → canonical prefix.
///
/// A namespace outside this table (for example LibreOffice's `loext` or
/// `officeooo` extensions) **cannot** produce a property key the consumer
/// accepts; its attributes are skipped and counted in
/// [`ProjectionStats::skipped_unmapped_properties`] — skipped but visible,
/// never silent.
fn canonical_prefix(namespace: &str) -> Option<&'static str> {
    Some(match namespace {
        "urn:oasis:names:tc:opendocument:xmlns:office:1.0" => "office",
        "urn:oasis:names:tc:opendocument:xmlns:style:1.0" => "style",
        "urn:oasis:names:tc:opendocument:xmlns:text:1.0" => "text",
        "urn:oasis:names:tc:opendocument:xmlns:table:1.0" => "table",
        "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" => "draw",
        "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" => "fo",
        "http://www.w3.org/1999/xlink" => "xlink",
        "http://purl.org/dc/elements/1.1/" => "dc",
        "urn:oasis:names:tc:opendocument:xmlns:meta:1.0" => "meta",
        "urn:oasis:names:tc:opendocument:xmlns:datastyle:1.0" => "number",
        "urn:oasis:names:tc:opendocument:xmlns:presentation:1.0" => "presentation",
        "urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" => "svg",
        "urn:oasis:names:tc:opendocument:xmlns:chart:1.0" => "chart",
        "urn:oasis:names:tc:opendocument:xmlns:dr3d:1.0" => "dr3d",
        "http://www.w3.org/1998/Math/MathML" => "math",
        "urn:oasis:names:tc:opendocument:xmlns:form:1.0" => "form",
        "urn:oasis:names:tc:opendocument:xmlns:script:1.0" => "script",
        "urn:oasis:names:tc:opendocument:xmlns:config:1.0" => "config",
        "urn:oasis:names:tc:opendocument:xmlns:database:1.0" => "db",
        "http://www.w3.org/2002/xforms" => "xforms",
        "urn:oasis:names:tc:opendocument:xmlns:smil-compatible:1.0" => "smil",
        "urn:oasis:names:tc:opendocument:xmlns:animation:1.0" => "anim",
        "http://www.w3.org/1999/xhtml" => "xhtml",
        "http://www.w3.org/2003/g/data-view#" => "grddl",
        "http://www.w3.org/XML/1998/namespace" => "xml",
        "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" => "manifest",
        "urn:oasis:names:tc:opendocument:xmlns:of:1.2" => "of",
        "http://relaxng.org/ns/structure/1.0" => "rng",
        "http://docs.oasis-open.org/ns/office/1.2/meta/odf#" => "odf",
        "http://docs.oasis-open.org/ns/office/1.2/meta/pkg#" => "pkg",
        _ => return None,
    })
}

/// Whether a style name is acceptable as the response schema's `semanticName`.
///
/// Equivalent to the request schema's pattern: no control characters, and
/// none of `/:@*[]<>"'\`.
fn is_semantic_name(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= 128
        && !value.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '/' | ':' | '@' | '*' | '[' | ']' | '<' | '>' | '"' | '\'' | '\\'
                )
        })
}

/// Empty values of these single style-reference attributes have no ODF
/// meaning in presentations, so the projection treats them as absent. Keep
/// this list narrow: an empty `style:list-style-name` or
/// `style:master-page-name` is semantically different from an absent one.
const PRESENTATION_EMPTY_STYLE_REFERENCES: &[(&str, &str)] = &[
    (TABLE_NAMESPACE, "style-name"),
    (TEXT_NAMESPACE, "style-name"),
    (TEXT_NAMESPACE, "cond-style-name"),
    (TEXT_NAMESPACE, "visited-style-name"),
    (TABLE_NAMESPACE, "paragraph-style-name"),
    (STYLE_NAMESPACE, "register-truth-ref-style-name"),
    (TABLE_NAMESPACE, "default-cell-style-name"),
];

fn effective_style_reference<'a>(
    presentation: bool,
    attribute_name: (&str, &str),
    value: Option<&'a str>,
) -> Option<&'a str> {
    value.filter(|value| {
        !(presentation
            && value.is_empty()
            && PRESENTATION_EMPTY_STYLE_REFERENCES.contains(&attribute_name))
    })
}

/// A single computed style property and its provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComputedStyleProperty {
    /// Shaped like `style:paragraph-properties/fo:text-align`.
    pub property_key: String,
    pub value: String,
    /// The style name that supplied the value; `default-style:<family>` for the default-style layer.
    pub style: String,
    /// `content.xml` or `styles.xml`.
    pub file: String,
    /// Level in the chain; 0 is the style the node specifies directly.
    pub level: usize,
    /// `style` or `default-style`.
    pub origin: String,
}

/// A paragraph's effective left margin, right margin and first-line indent.
///
/// LibreOffice stores an indent given in font-relative units (`ic`, `em`) as
/// `loext:margin-left`/`loext:margin-right`/`loext:text-indent`, which
/// `computedProperties` cannot list, so a caller comparing layouts cannot see
/// the indent the paragraph is actually laid out with. The resolution follows
/// what LibreOffice 26.2 renders:
///
/// - Each of the three is inherited as a whole: the nearest style in the chain
///   that declares it, in either namespace, supplies the value. For the
///   first-line indent `style:auto-text-indent` belongs to the same unit, so a
///   style declaring only that attribute resets the indent to zero.
/// - Within one element, the later of the `fo:` and `loext:` attributes in
///   document order wins. What LibreOffice's import ignores (an `fo:` indent in
///   `ic` or `em`, a `style:auto-text-indent` other than `true`/`false`) counts
///   as absent, and `fo:margin` stands in for a missing `fo:margin-left` or
///   `fo:margin-right`, taking precedence over `loext:`.
/// - `ic` is the CJK font size (`style:font-size-asian`). `em` is the size of
///   the font at the start of the line, which depends on its script, so it is
///   converted only when the western, asian and complex sizes are equal.
///
/// A value that depends on something the projection does not model is
/// reported as unresolved rather than guessed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveIndents {
    pub margin_left: EffectiveIndent,
    pub margin_right: EffectiveIndent,
    pub text_indent: EffectiveIndent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveIndent {
    /// Hundredths of a point, serialized as a number of points; `None` when unresolved.
    #[serde(rename = "pt", with = "centipoints")]
    pub centipoints: Option<i64>,
    /// The declaration that decided the value; `None` when no style declares it.
    pub source: Option<IndentSource>,
    /// Why the value is unresolved: `NUMBERING_MAY_APPLY`, `AUTO_TEXT_INDENT`,
    /// `RELATIVE_VALUE`, `FONT_SIZE_UNRESOLVED`, `SCRIPT_DEPENDENT` or
    /// `VALUE_UNSUPPORTED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unresolved: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IndentSource {
    /// Shaped like `style:paragraph-properties/loext:margin-left`.
    pub attribute: String,
    pub value: String,
    /// The style name, or `default-style:paragraph`.
    pub style: String,
    /// Level in the chain; 0 is the style the node specifies directly.
    pub level: usize,
}

/// Hundredths of a point as a JSON number of points.
mod centipoints {
    use serde::{Deserialize, Deserializer, Serializer};

    #[allow(clippy::ref_option)] // The signature `serde(with)` requires.
    pub fn serialize<S: Serializer>(value: &Option<i64>, serializer: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(centipoints) => serializer.serialize_f64(*centipoints as f64 / 100.0),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<i64>, D::Error> {
        Ok(Option::<f64>::deserialize(deserializer)?.map(|points| (points * 100.0).round() as i64))
    }
}

/// A node in the projection. `frame`/`table` are structural markers with no style.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectionNode {
    /// Element-index path, sharing the same address space as `paragraph-path`.
    pub address: String,
    /// `paragraph`/`heading`/`span`/`frame`/`table`.
    pub kind: String,
    pub excerpt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outline_level: Option<String>,
    pub style_name: Option<String>,
    /// Sorted by `property_key` in lexicographic order (deterministic).
    pub computed_properties: Vec<ComputedStyleProperty>,
    /// Present for `paragraph` and `heading` nodes only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_indents: Option<EffectiveIndents>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectionStats {
    pub node_count: usize,
    pub auto_content_styles: usize,
    pub common_styles: usize,
    pub default_styles: usize,
    pub skipped_master_styles: usize,
    /// Style names referenced in a chain but never defined (sorted, deduplicated).
    pub unresolved_style_refs: Vec<String>,
    pub style_cycles: usize,
    /// Count of properties skipped because their namespace isn't in the canonical table (see [`canonical_prefix`]).
    pub skipped_unmapped_properties: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentProjection {
    pub document_family: String,
    pub nodes: Vec<ProjectionNode>,
    pub stats: ProjectionStats,
}

#[derive(Debug, Clone)]
struct StyleDef {
    file: &'static str,
    parent: Option<String>,
    /// `style:list-style-name`; an empty value switches numbering off.
    list_style_name: Option<String>,
    /// (props element canonical name, attribute canonical name, value).
    properties: Vec<(String, String, String)>,
    /// Paragraph indent declarations, in document order.
    indents: Vec<IndentDeclaration>,
    /// Number of attributes in this style definition skipped because their namespace couldn't be mapped.
    skipped: usize,
}

/// An attribute of `style:paragraph-properties` that sets a paragraph indent.
#[derive(Debug, Clone)]
struct IndentDeclaration {
    /// `margin`, `margin-left`, `margin-right`, `text-indent` or `auto-text-indent`.
    local: &'static str,
    /// `fo`, `loext` or `style`.
    prefix: &'static str,
    /// Shaped like `style:paragraph-properties/loext:margin-left`.
    attribute: String,
    value: String,
}

#[derive(Debug, Default)]
struct StyleDb {
    auto_content: BTreeMap<(String, String), StyleDef>,
    /// Automatic styles from `styles.xml` are observed for presentation
    /// accounting but never participate in a `content.xml` node's chain.
    auto_styles: BTreeMap<(String, String), StyleDef>,
    common: BTreeMap<(String, String), StyleDef>,
    defaults: BTreeMap<String, StyleDef>,
    skipped_master_styles: usize,
}

struct ChainLevel {
    style: String,
    file: &'static str,
    origin: &'static str,
    list_style_name: Option<String>,
    properties: Vec<(String, String, String)>,
    indents: Vec<IndentDeclaration>,
}

#[derive(Default)]
struct ChainStats {
    unresolved: BTreeSet<String>,
    cycles: usize,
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

fn element_children(xot: &Xot, node: Node) -> Vec<Node> {
    xot.children(node)
        .filter(|child| xot.element(*child).is_some())
        .collect()
}

fn element_name(xot: &Xot, node: Node) -> Option<(String, String)> {
    let element = xot.element(node)?;
    let (local, namespace) = xot.name_ns_str(element.name());
    Some((namespace.to_owned(), local.to_owned()))
}

fn collect_text(xot: &Xot, node: Node, out: &mut String) {
    for child in xot.children(node) {
        if let Some(text) = xot.text_str(child) {
            out.push_str(text);
        } else if xot.element(child).is_some() {
            collect_text(xot, child, out);
        }
    }
}

/// Read the `*-properties` child element attributes of a `style:style`/`style:default-style`.
fn read_style_def(xot: &Xot, node: Node, file: &'static str) -> StyleDef {
    let mut properties = Vec::new();
    let mut indents = Vec::new();
    let mut skipped = 0usize;
    for child in element_children(xot, node) {
        let Some((child_namespace, child_local)) = element_name(xot, child) else {
            continue;
        };
        if !child_local.ends_with("-properties") {
            continue;
        }
        if child_namespace == STYLE_NAMESPACE && child_local == "paragraph-properties" {
            indents.extend(xot.attributes(child).iter().filter_map(|(name, value)| {
                let (attr_local, attr_namespace) = xot.name_ns_str(name);
                indent_declaration(attr_namespace, attr_local, value)
            }));
        }
        let Some(props_prefix) = canonical_prefix(&child_namespace) else {
            skipped += xot.attributes(child).len();
            continue;
        };
        let props_name = format!("{props_prefix}:{child_local}");
        for (name, value) in xot.attributes(child).iter() {
            let (attr_local, attr_namespace) = xot.name_ns_str(name);
            match canonical_prefix(attr_namespace) {
                Some(attr_prefix) => properties.push((
                    props_name.clone(),
                    format!("{attr_prefix}:{attr_local}"),
                    value.clone(),
                )),
                None => skipped += 1,
            }
        }
    }
    StyleDef {
        file,
        parent: attribute(xot, node, STYLE_NAMESPACE, "parent-style-name").map(str::to_owned),
        list_style_name: attribute(xot, node, STYLE_NAMESPACE, "list-style-name")
            .map(str::to_owned),
        properties,
        indents,
        skipped,
    }
}

/// Walk a part and sort its style definitions into a [`StyleDb`].
///
/// Bucket semantics: styles inside `office:styles` are common, styles inside
/// `office:automatic-styles` are automatic (only those from `content.xml` are
/// taken), and `office:master-styles` is skipped wholesale and counted.
fn collect_styles(xot: &Xot, root: Node, file: &'static str, db: &mut StyleDb) {
    fn walk(xot: &Xot, node: Node, file: &'static str, db: &mut StyleDb, bucket: u8) {
        let Some((namespace, local)) = element_name(xot, node) else {
            // Non-element nodes (e.g. the document node): not classified, but still walked.
            for child in element_children(xot, node) {
                walk(xot, child, file, db, bucket);
            }
            return;
        };
        let next_bucket = if namespace == OFFICE_NAMESPACE {
            match local.as_str() {
                "styles" => 1,
                "automatic-styles" => 2,
                "master-styles" => {
                    db.skipped_master_styles += 1;
                    return;
                }
                _ => bucket,
            }
        } else {
            bucket
        };

        if namespace == STYLE_NAMESPACE && local == "style" {
            let family = attribute(xot, node, STYLE_NAMESPACE, "family")
                .unwrap_or_default()
                .to_owned();
            let name = attribute(xot, node, STYLE_NAMESPACE, "name")
                .unwrap_or_default()
                .to_owned();
            let def = read_style_def(xot, node, file);
            match (next_bucket, file) {
                (2, "content.xml") => {
                    db.auto_content.insert((family, name), def);
                }
                (1, _) => {
                    db.common.insert((family, name), def);
                }
                (2, "styles.xml") => {
                    db.auto_styles.insert((family, name), def);
                }
                _ => {}
            }
        } else if namespace == STYLE_NAMESPACE && local == "default-style" && next_bucket == 1 {
            let family = attribute(xot, node, STYLE_NAMESPACE, "family")
                .unwrap_or_default()
                .to_owned();
            db.defaults.insert(family, read_style_def(xot, node, file));
        }

        for child in element_children(xot, node) {
            walk(xot, child, file, db, next_bucket);
        }
    }
    walk(xot, root, file, db, 0);
}

/// Resolve one parent-style chain without appending the family default.
/// `used` is the number of levels already occupied by earlier inheritance
/// layers, so the response schema's level limit applies to the merged chain.
fn resolve_style_levels(
    db: &StyleDb,
    family: &str,
    start: Option<&str>,
    stats: &mut ChainStats,
    used: usize,
) -> Result<Vec<ChainLevel>> {
    let mut chain = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut current = start.map(str::to_owned);
    while let Some(name) = current {
        if !seen.insert(name.clone()) {
            stats.cycles += 1;
            break;
        }
        if used + chain.len() >= MAX_CHAIN_LEVEL {
            return Err(projection_error("PROJECTION_STYLE_CHAIN_TOO_DEEP"));
        }
        let key = (family.to_owned(), name.clone());
        match db.auto_content.get(&key).or_else(|| db.common.get(&key)) {
            Some(def) => {
                chain.push(ChainLevel {
                    style: name,
                    file: def.file,
                    origin: "style",
                    list_style_name: def.list_style_name.clone(),
                    properties: def.properties.clone(),
                    indents: def.indents.clone(),
                });
                current = def.parent.clone();
            }
            None => {
                stats.unresolved.insert(name);
                break;
            }
        }
    }
    Ok(chain)
}

/// Append the family default exactly once, after all explicit inheritance
/// layers. Appending it between layers would let the default hide properties
/// supplied by a drawing shape's text style.
fn append_default_level(db: &StyleDb, family: &str, chain: &mut Vec<ChainLevel>) -> Result<()> {
    let Some(def) = db.defaults.get(family) else {
        return Ok(());
    };
    if chain.len() >= MAX_CHAIN_LEVEL {
        return Err(projection_error("PROJECTION_STYLE_CHAIN_TOO_DEEP"));
    }
    chain.push(ChainLevel {
        style: format!("default-style:{family}"),
        file: def.file,
        origin: "default-style",
        list_style_name: def.list_style_name.clone(),
        properties: def.properties.clone(),
        indents: def.indents.clone(),
    });
    Ok(())
}

#[derive(Clone, Copy)]
struct StyleSegment<'a> {
    family: &'a str,
    start: Option<&'a str>,
}

/// Resolve all explicit inheritance segments and append one default for the
/// node family. Earlier levels win when properties are flattened.
fn resolve_chain(
    db: &StyleDb,
    family: &str,
    segments: &[StyleSegment<'_>],
    stats: &mut ChainStats,
) -> Result<Vec<ChainLevel>> {
    let mut chain = Vec::new();
    for segment in segments {
        let used = chain.len();
        let mut segment_chain =
            resolve_style_levels(db, segment.family, segment.start, stats, used)?;
        chain.append(&mut segment_chain);
    }
    append_default_level(db, family, &mut chain)?;
    Ok(chain)
}

fn format_address(path: &[usize]) -> Result<String> {
    if path.is_empty() || path.len() > MAX_ADDRESS_DEPTH {
        return Err(projection_error("PROJECTION_ADDRESS_UNREPRESENTABLE"));
    }
    if path.iter().any(|segment| *segment > MAX_ADDRESS_SEGMENT) {
        return Err(projection_error("PROJECTION_ADDRESS_UNREPRESENTABLE"));
    }
    Ok(path
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("/"))
}

/// A projected node's style reference: which attribute to read, which family it counts as.
///
/// `family` is `&'static str` rather than `Option`, so `project_node()`
/// **unconditionally** has a family — "no family" isn't a representable state.
pub struct StyleRef {
    /// `(namespace, local)`.
    pub attr: (&'static str, &'static str),
    pub family: &'static str,
    /// For provenance; always `"primary"` in this version.
    pub role: &'static str,
}

/// The spec for a projected node: one row per kind.
///
/// This is the single source of truth for "what the projection reads",
/// replacing three separate string-`kind`-keyed parallel matches
/// (`node_kind()`/`node_family()`/`style_reference_attribute()`). The old
/// representation's failure mode was observed directly: adding a kind to
/// `node_kind()` without also updating `node_family()` still passed all 248
/// tests at the time, including the one meant to pin that invariant, because
/// `NODE_KINDS` was a hand-maintained mirror that no production code actually
/// consumed.
pub struct NodeSpec {
    /// `(namespace, local)`.
    pub element: (&'static str, &'static str),
    pub kind: &'static str,
    /// The primary style reference. **Guaranteed to exist by the type
    /// itself** — this is what turns the invariant from "held together by a
    /// test that didn't actually catch violations" into a structural
    /// property.
    pub primary: StyleRef,
    /// Any other style references. The shape is established up front but
    /// **always empty in this version** (enforced by
    /// `every_node_spec_row_has_only_a_primary_reference`). A non-empty list
    /// requires first answering three questions: which reference wins for
    /// the same `propertyKey`, how `computedProperties[]` would indicate
    /// which reference a value came from, and how that would change the
    /// existing `project` response shape.
    pub secondary: &'static [StyleRef],
}

impl NodeSpec {
    /// All style references for this row (primary plus the rest), for
    /// mechanical comparison against the `node-ref` class.
    pub fn refs(&self) -> impl Iterator<Item = &StyleRef> {
        std::iter::once(&self.primary).chain(self.secondary)
    }
}

/// The node kinds the projection understands. Behavior matches the
/// element-classification logic exactly.
///
/// The two added rows have the same shape as the existing six (a primary
/// reference, no secondary reference) and reuse the existing style-resolution
/// machinery: `read_style_def()` doesn't enumerate property-element names, so
/// `style:table-row-properties`/`style:table-column-properties` were already
/// representable; `resolve_chain()` looks up `(family, name)` in automatic
/// styles then common styles, ending at `default-style:{family}`. **No new
/// parsing code path was added.**
///
/// A covered table cell has its own table-cell-family style reference. It is
/// represented independently from an ordinary table-cell node so its style
/// can be resolved and safely rewritten.
/// **`loext:table-row`/`loext:table-column` are also absent** — they aren't
/// `table:` elements, so the walk counts them toward the index without
/// emitting a node for them.
pub const NODE_SPECS: &[NodeSpec] = &[
    NodeSpec {
        element: (TEXT_NAMESPACE, "p"),
        kind: "paragraph",
        primary: StyleRef {
            attr: (TEXT_NAMESPACE, "style-name"),
            family: PARAGRAPH_FAMILY,
            role: "primary",
        },
        secondary: &[],
    },
    NodeSpec {
        element: (TEXT_NAMESPACE, "h"),
        kind: "heading",
        primary: StyleRef {
            attr: (TEXT_NAMESPACE, "style-name"),
            family: PARAGRAPH_FAMILY,
            role: "primary",
        },
        secondary: &[],
    },
    NodeSpec {
        element: (TEXT_NAMESPACE, "span"),
        kind: "span",
        primary: StyleRef {
            attr: (TEXT_NAMESPACE, "style-name"),
            family: "text",
            role: "primary",
        },
        secondary: &[],
    },
    NodeSpec {
        element: (TABLE_NAMESPACE, "table"),
        kind: "table",
        primary: StyleRef {
            attr: (TABLE_NAMESPACE, "style-name"),
            family: "table",
            role: "primary",
        },
        secondary: &[],
    },
    NodeSpec {
        element: (TABLE_NAMESPACE, "table-cell"),
        kind: "table-cell",
        primary: StyleRef {
            attr: (TABLE_NAMESPACE, "style-name"),
            family: "table-cell",
            role: "primary",
        },
        secondary: &[],
    },
    NodeSpec {
        element: (TABLE_NAMESPACE, "covered-table-cell"),
        kind: "covered-table-cell",
        primary: StyleRef {
            attr: (TABLE_NAMESPACE, "style-name"),
            family: "table-cell",
            role: "primary",
        },
        secondary: &[],
    },
    // The two rows below use the same `elementPath` addressing as everything
    // else. A table-column element carrying `table:number-columns-repeated="N"`
    // is projected as **one** node, and its computed style applies to every
    // column it represents.
    NodeSpec {
        element: (TABLE_NAMESPACE, "table-row"),
        kind: "table-row",
        primary: StyleRef {
            attr: (TABLE_NAMESPACE, "style-name"),
            family: "table-row",
            role: "primary",
        },
        secondary: &[],
    },
    NodeSpec {
        element: (TABLE_NAMESPACE, "table-column"),
        kind: "table-column",
        primary: StyleRef {
            attr: (TABLE_NAMESPACE, "style-name"),
            family: "table-column",
            role: "primary",
        },
        secondary: &[],
    },
    NodeSpec {
        element: (DRAW_NAMESPACE, "frame"),
        kind: "frame",
        primary: StyleRef {
            attr: (DRAW_NAMESPACE, "style-name"),
            family: "graphic",
            role: "primary",
        },
        secondary: &[],
    },
];

/// The `content.xml`-side triples **treated as style references**.
///
/// **The `NotAReference` rows are deliberately excluded** — their values can
/// coincide with style names but belong to a different identifier space; the
/// rationale for excluding them is that including them would only ever
/// surface harmless extra matches, not false positives, so there is no
/// safety reason to include them.
///
/// This is pinned by a test elsewhere in the crate that checks the union of
/// this function's output against a full re-derivation from the reference
/// table, so the two cannot silently diverge as the classification table
/// changes.
#[doc(hidden)]
pub fn content_reference_carriers()
-> BTreeSet<(&'static str, &'static str, &'static str, &'static str)> {
    STYLE_REFERENCE_SOURCES
        .iter()
        .filter(|source| {
            source.part == CONTENT
                && matches!(
                    source.class,
                    RefClass::NodeRef
                        | RefClass::InheritedCell
                        | RefClass::Chain
                        | RefClass::KnownUnread
                )
        })
        .map(|source| {
            (
                source.element.0,
                source.element.1,
                source.attribute.0,
                source.attribute.1,
            )
        })
        .collect()
}

/// Whether an element carries the paragraph style inherited by text inside
/// a drawing shape. The classification table is the single source of truth:
/// adding or removing a classified carrier changes this predicate with it.
fn is_shape_text_style_carrier(element: (&str, &str)) -> bool {
    STYLE_REFERENCE_SOURCES.iter().any(|source| {
        source.part == CONTENT
            && source.element == element
            && source.attribute == (DRAW_NAMESPACE, "text-style-name")
    })
}

/// The projection spec for this element; `None` if it doesn't produce a node.
fn node_spec(namespace: &str, local: &str) -> Option<&'static NodeSpec> {
    NODE_SPECS
        .iter()
        .find(|spec| spec.element == (namespace, local))
}

/// Classification of a style reference source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefClass {
    /// Read by the projection as a node's style reference. **Matches the refs
    /// of [`NODE_SPECS`] exactly.**
    NodeRef,
    /// A row or column default that the projection applies to an unstyled
    /// ordinary table cell.
    InheritedCell,
    /// An inheritance source handled by `resolve_chain()`, not a node
    /// reference. This includes both `style:parent-style-name` and the nearest
    /// drawing-shape ancestor's `draw:text-style-name`.
    Chain,
    /// **Known** to be a style reference, but **deliberately not read** in this version.
    KnownUnread,
    /// The value can coincide with a style name, but belongs to a different identifier space.
    NotAReference,
}

/// A classified (part, element, attribute) triple.
pub struct RefSource {
    /// `"content.xml"` or `"styles.xml"`.
    pub part: &'static str,
    /// Element `(namespace, local)`.
    pub element: (&'static str, &'static str),
    /// Attribute `(namespace, local)`.
    pub attribute: (&'static str, &'static str),
    pub class: RefClass,
}

const LOEXT_NAMESPACE: &str =
    "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0";
const FO_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0";
const NUMBER_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:datastyle:1.0";
const PRESENTATION_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:presentation:1.0";
const ANIM_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:animation:1.0";

const CONTENT: &str = "content.xml";
const STYLES: &str = "styles.xml";

macro_rules! ref_source {
    ($part:expr, ($ens:expr, $el:literal), ($ans:expr, $at:literal), $class:expr) => {
        RefSource {
            part: $part,
            element: ($ens, $el),
            attribute: ($ans, $at),
            class: $class,
        }
    };
}

/// The **frozen classification table**: every (part, element, attribute)
/// triple whose value could plausibly be a style name.
///
/// During a scan, any triple not listed here rejects the whole projection
/// with `PROJECTION_UNCLASSIFIED_STYLE_REFERENCE` — an unknown reference
/// fails closed rather than being silently ignored.
///
/// The table currently holds 258 triples, pinned by
/// `reference_source_table_has_no_duplicate_triples`. It was built from a
/// small real-world document sample and later extended to cover
/// specification-derived rows and the `loext:*` extension namespace; the
/// observed zero-unclassified rate on that sample cannot be extrapolated to
/// documents in general.
///
/// **The table is keyed by part, and that keying has no gaps**: every row's
/// twin row for the other part must also be in the table (checked by
/// `reference_source_table_is_closed_under_part_swap`), the twin row's class
/// is determined by a total function from the `content.xml`-side class
/// (checked by `twin_row_class_follows_a_total_function`), and the
/// part-symmetric rows never introduce a new (element, attribute) pair beyond
/// what was already classified for the other part.
pub const STYLE_REFERENCE_SOURCES: &[RefSource] = &[
    // --- node-ref (matches NODE_SPECS) ---
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "p"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::NodeRef
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "h"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::NodeRef
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "span"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::NodeRef
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "table"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::NodeRef
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "table-cell"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::NodeRef
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "covered-table-cell"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::NodeRef
    ),
    // The two rows below flip from `KnownUnread` to `NodeRef`. Their
    // `styles.xml` twin rows **stay `KnownUnread`** (the total function maps
    // `NodeRef` to `KnownUnread`), so this flip doesn't change the size of
    // the gate domain (63) — it only moves two rows from "no family
    // annotation" to "determinate".
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "table-row"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::NodeRef
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "table-column"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::NodeRef
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "table-row"),
        (TABLE_NAMESPACE, "default-cell-style-name"),
        RefClass::InheritedCell
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "table-column"),
        (TABLE_NAMESPACE, "default-cell-style-name"),
        RefClass::InheritedCell
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "frame"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::NodeRef
    ),
    // --- inheritance chains ---
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "style"),
        (STYLE_NAMESPACE, "parent-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "style"),
        (STYLE_NAMESPACE, "parent-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "custom-shape"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "frame"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    // --- known-unread: this element isn't projected ---
    // `table:table-row`/`table:table-column`'s content-side rows used to be
    // here; they now live in the node-ref section above.
    // --- known-unread: LibreOffice extension namespace; validation behavior undecided ---
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "p"),
        (LOEXT_NAMESPACE, "marker-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "h"),
        (LOEXT_NAMESPACE, "marker-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "p"),
        (LOEXT_NAMESPACE, "marker-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "style"),
        (LOEXT_NAMESPACE, "linked-style-name"),
        RefClass::KnownUnread
    ),
    // --- known-unread: this element has no kind (not yet evaluated) ---
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "custom-shape"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "g"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "line"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "connector"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "a"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "a"),
        (TEXT_NAMESPACE, "visited-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "section"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    // --- known-unread: a node's second reference (none remain in this version) ---
    // --- known-unread: index/table-of-contents templates (no kind) ---
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "table-of-content-entry-template"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "index-entry-link-start"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "table-of-content"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "index-title-template"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "index-source-style"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    // --- known-unread: list-level styles (no kind) ---
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "list-level-style-number"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "list-level-style-number"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "list-level-style-bullet"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "list-level-style-bullet"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "outline-level-style"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    // --- known-unread: list-style resolution is not implemented ---
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "list"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "style"),
        (STYLE_NAMESPACE, "list-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "style"),
        (STYLE_NAMESPACE, "list-style-name"),
        RefClass::KnownUnread
    ),
    // --- known-unread: list-valued reference attributes and conditional-style mapping ---
    // List-valued reference attributes are a **known-dangerous category**:
    // `text:class-names="Standard P42"` as a whole string is not equal to
    // `P42`, so a whole-value comparison would wrongly judge `P42` unused. A
    // token-aware scan can see through this; the projection cannot (this
    // file never reads `class-names` at all) — that gap has to be carried by
    // reasoning elsewhere rather than closed here. Listing it explicitly here
    // makes the gap something that can actually be triggered and observed.
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "p"),
        (TEXT_NAMESPACE, "class-names"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "h"),
        (TEXT_NAMESPACE, "class-names"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "span"),
        (TEXT_NAMESPACE, "class-names"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "p"),
        (TEXT_NAMESPACE, "class-names"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "h"),
        (TEXT_NAMESPACE, "class-names"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "span"),
        (TEXT_NAMESPACE, "class-names"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "map"),
        (STYLE_NAMESPACE, "apply-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "map"),
        (STYLE_NAMESPACE, "apply-style-name"),
        RefClass::KnownUnread
    ),
    // --- known-unread: styles.xml content is not projected (part scope) ---
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "p"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "span"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "frame"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    // --- known-unread: master-page/page-layout graph (a different shape than resolve_chain()) ---
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "master-page"),
        (STYLE_NAMESPACE, "page-layout-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "master-page"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "style"),
        (STYLE_NAMESPACE, "master-page-name"),
        RefClass::KnownUnread
    ),
    // --- known-unread: other edges of the style graph (not inheritance) ---
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "style"),
        (STYLE_NAMESPACE, "next-style-name"),
        RefClass::KnownUnread
    ),
    // --- not-a-reference ---
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "table"),
        (TABLE_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "style"),
        (STYLE_NAMESPACE, "display-name"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "list-style"),
        (STYLE_NAMESPACE, "display-name"),
        RefClass::NotAReference
    ),
    // --- part-symmetric additions ---
    // Each row's (element, attribute) equals some existing row's; only
    // `part` differs. The class follows the total function described above:
    // same class, except a `NodeRef` row's `styles.xml`-side twin is
    // downgraded to `KnownUnread` — the projection only walks nodes in
    // `content.xml`, as pinned by the tail of
    // `node_ref_class_matches_node_specs_exactly`.
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "list-style"),
        (STYLE_NAMESPACE, "display-name"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "master-page"),
        (STYLE_NAMESPACE, "page-layout-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "master-page"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "outline-level-style"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "style"),
        (STYLE_NAMESPACE, "display-name"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "style"),
        (LOEXT_NAMESPACE, "linked-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "style"),
        (STYLE_NAMESPACE, "next-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "a"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "a"),
        (TEXT_NAMESPACE, "visited-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "connector"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "covered-table-cell"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "custom-shape"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "custom-shape"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "frame"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "g"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "h"),
        (LOEXT_NAMESPACE, "marker-style-name"),
        RefClass::KnownUnread
    ),
    // The content side is `NodeRef`; this side is downgraded to `KnownUnread`.
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "h"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "index-entry-link-start"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "index-source-style"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "index-title-template"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "line"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "list"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "section"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "style"),
        (STYLE_NAMESPACE, "master-page-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "table"),
        (TABLE_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    // The content side is `NodeRef`; this side is downgraded to `KnownUnread`.
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "table"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    // The content side is `NodeRef`; this side is downgraded to `KnownUnread`.
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "table-cell"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "table-column"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "table-column"),
        (TABLE_NAMESPACE, "default-cell-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "table-of-content"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "table-of-content-entry-template"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "table-row"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "table-row"),
        (TABLE_NAMESPACE, "default-cell-style-name"),
        RefClass::KnownUnread
    ),
    // --- specification-derived additions ---
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "connector"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "connector"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "date"),
        (STYLE_NAMESPACE, "data-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "date"),
        (STYLE_NAMESPACE, "data-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "illustration-index"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "illustration-index"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "index-title"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "index-title"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "line"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "line"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "linenumbering-configuration"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "linenumbering-configuration"),
        (TEXT_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "list-item"),
        (TEXT_NAMESPACE, "style-override"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "list-item"),
        (TEXT_NAMESPACE, "style-override"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "list-level-style-number"),
        (STYLE_NAMESPACE, "num-list-format-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "list-level-style-number"),
        (STYLE_NAMESPACE, "num-list-format-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "master-page"),
        (STYLE_NAMESPACE, "next-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "master-page"),
        (STYLE_NAMESPACE, "next-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "notes-configuration"),
        (TEXT_NAMESPACE, "citation-body-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "notes-configuration"),
        (TEXT_NAMESPACE, "citation-body-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "notes-configuration"),
        (TEXT_NAMESPACE, "citation-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "notes-configuration"),
        (TEXT_NAMESPACE, "citation-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "notes-configuration"),
        (TEXT_NAMESPACE, "master-page-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "notes-configuration"),
        (TEXT_NAMESPACE, "master-page-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "outline-level-style"),
        (STYLE_NAMESPACE, "num-list-format-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "outline-level-style"),
        (STYLE_NAMESPACE, "num-list-format-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "polyline"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "polyline"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "polyline"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "polyline"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "rect"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "rect"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "rect"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "rect"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "table-formula"),
        (STYLE_NAMESPACE, "data-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "table-formula"),
        (STYLE_NAMESPACE, "data-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "bookmark"),
        (TEXT_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "bookmark"),
        (TEXT_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "default-style"),
        (STYLE_NAMESPACE, "family"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "default-style"),
        (STYLE_NAMESPACE, "family"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "enhanced-geometry"),
        (DRAW_NAMESPACE, "enhanced-path"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "enhanced-geometry"),
        (DRAW_NAMESPACE, "enhanced-path"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "frame"),
        (TEXT_NAMESPACE, "anchor-type"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "frame"),
        (TEXT_NAMESPACE, "anchor-type"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "graphic-properties"),
        (TEXT_NAMESPACE, "anchor-type"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "graphic-properties"),
        (TEXT_NAMESPACE, "anchor-type"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "graphic-properties"),
        (STYLE_NAMESPACE, "horizontal-rel"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "graphic-properties"),
        (STYLE_NAMESPACE, "horizontal-rel"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "graphic-properties"),
        (STYLE_NAMESPACE, "vertical-rel"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "graphic-properties"),
        (STYLE_NAMESPACE, "vertical-rel"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "illustration-index-source"),
        (TEXT_NAMESPACE, "caption-sequence-name"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "illustration-index-source"),
        (TEXT_NAMESPACE, "caption-sequence-name"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "list-level-style-number"),
        (STYLE_NAMESPACE, "num-format"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "list-level-style-number"),
        (STYLE_NAMESPACE, "num-format"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "list-level-style-number"),
        (STYLE_NAMESPACE, "num-prefix"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "list-level-style-number"),
        (STYLE_NAMESPACE, "num-prefix"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "list-level-style-number"),
        (STYLE_NAMESPACE, "num-suffix"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "list-level-style-number"),
        (STYLE_NAMESPACE, "num-suffix"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "sequence"),
        (TEXT_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "sequence"),
        (TEXT_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (TEXT_NAMESPACE, "sequence-decl"),
        (TEXT_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (TEXT_NAMESPACE, "sequence-decl"),
        (TEXT_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "style"),
        (STYLE_NAMESPACE, "family"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "style"),
        (STYLE_NAMESPACE, "family"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "text-properties"),
        (FO_NAMESPACE, "font-style"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "text-properties"),
        (FO_NAMESPACE, "font-style"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "text-properties"),
        (STYLE_NAMESPACE, "font-style-asian"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "text-properties"),
        (STYLE_NAMESPACE, "font-style-asian"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "text-properties"),
        (FO_NAMESPACE, "font-variant"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "text-properties"),
        (FO_NAMESPACE, "font-variant"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "text-properties"),
        (FO_NAMESPACE, "font-weight"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "text-properties"),
        (FO_NAMESPACE, "font-weight"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "text-properties"),
        (STYLE_NAMESPACE, "font-weight-asian"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "text-properties"),
        (STYLE_NAMESPACE, "font-weight-asian"),
        RefClass::NotAReference
    ),
    // --- drawing-shape paragraph-style inheritance carriers ---
    // These are the remaining schema-defined carriers of
    // `draw:text-style-name`. Classifying every carrier prevents equivalent
    // shapes from receiving different acceptance and inheritance behavior.
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "caption"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "caption"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "circle"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "circle"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "control"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "control"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "ellipse"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "ellipse"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "measure"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "measure"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "path"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "path"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "polygon"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "polygon"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "regular-polygon"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "regular-polygon"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (OFFICE_NAMESPACE, "annotation"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (OFFICE_NAMESPACE, "annotation"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::Chain
    ),
    // --- `loext:*` placement ---
    ref_source!(
        CONTENT,
        (LOEXT_NAMESPACE, "covered-table-cell"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (LOEXT_NAMESPACE, "covered-table-cell"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (LOEXT_NAMESPACE, "table"),
        (TABLE_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (LOEXT_NAMESPACE, "table"),
        (TABLE_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (LOEXT_NAMESPACE, "table"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (LOEXT_NAMESPACE, "table"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (LOEXT_NAMESPACE, "table-cell"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (LOEXT_NAMESPACE, "table-cell"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (LOEXT_NAMESPACE, "table-column"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (LOEXT_NAMESPACE, "table-column"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (LOEXT_NAMESPACE, "table-row"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (LOEXT_NAMESPACE, "table-row"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    // Presentation and animation carriers observed by the public scan. Only
    // the frame presentation style participates in inheritance; the other
    // style-shaped values remain classified so unknown carriers still fail closed.
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "frame"),
        (PRESENTATION_NAMESPACE, "style-name"),
        RefClass::Chain
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "frame"),
        (PRESENTATION_NAMESPACE, "style-name"),
        RefClass::Chain
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "page"),
        (DRAW_NAMESPACE, "master-page-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "page"),
        (DRAW_NAMESPACE, "master-page-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "page-thumbnail"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "page-thumbnail"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "page-thumbnail"),
        (PRESENTATION_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "page-thumbnail"),
        (PRESENTATION_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "page"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "page"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (PRESENTATION_NAMESPACE, "date-time-decl"),
        (STYLE_NAMESPACE, "data-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (PRESENTATION_NAMESPACE, "date-time-decl"),
        (STYLE_NAMESPACE, "data-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (PRESENTATION_NAMESPACE, "notes"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (PRESENTATION_NAMESPACE, "notes"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (PRESENTATION_NAMESPACE, "notes"),
        (STYLE_NAMESPACE, "page-layout-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (PRESENTATION_NAMESPACE, "notes"),
        (STYLE_NAMESPACE, "page-layout-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "graphic-properties"),
        (DRAW_NAMESPACE, "fill-gradient-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "graphic-properties"),
        (DRAW_NAMESPACE, "fill-gradient-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "handout-master"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "handout-master"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "handout-master"),
        (STYLE_NAMESPACE, "page-layout-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "handout-master"),
        (STYLE_NAMESPACE, "page-layout-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "body"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "body"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "even-columns"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "even-columns"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "even-rows"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "even-rows"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "first-column"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "first-column"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "first-row"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "first-row"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "last-column"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "last-column"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "last-row"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "last-row"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "odd-columns"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "odd-columns"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "odd-rows"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "odd-rows"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (ANIM_NAMESPACE, "animate"),
        (ANIM_NAMESPACE, "sub-item"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (ANIM_NAMESPACE, "animate"),
        (ANIM_NAMESPACE, "sub-item"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (ANIM_NAMESPACE, "set"),
        (ANIM_NAMESPACE, "sub-item"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (ANIM_NAMESPACE, "set"),
        (ANIM_NAMESPACE, "sub-item"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (ANIM_NAMESPACE, "transitionFilter"),
        (ANIM_NAMESPACE, "sub-item"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (ANIM_NAMESPACE, "transitionFilter"),
        (ANIM_NAMESPACE, "sub-item"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "custom-shape"),
        (DRAW_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "custom-shape"),
        (DRAW_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "frame"),
        (DRAW_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "frame"),
        (DRAW_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "frame"),
        (PRESENTATION_NAMESPACE, "class"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "frame"),
        (PRESENTATION_NAMESPACE, "class"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "g"),
        (DRAW_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "g"),
        (DRAW_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "gradient"),
        (DRAW_NAMESPACE, "display-name"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "gradient"),
        (DRAW_NAMESPACE, "display-name"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "gradient"),
        (DRAW_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "gradient"),
        (DRAW_NAMESPACE, "name"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (PRESENTATION_NAMESPACE, "placeholder"),
        (PRESENTATION_NAMESPACE, "object"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (PRESENTATION_NAMESPACE, "placeholder"),
        (PRESENTATION_NAMESPACE, "object"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "graphic-properties"),
        (DRAW_NAMESPACE, "color-mode"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "graphic-properties"),
        (DRAW_NAMESPACE, "color-mode"),
        RefClass::NotAReference
    ),
    ref_source!(
        CONTENT,
        (STYLE_NAMESPACE, "master-page"),
        (STYLE_NAMESPACE, "display-name"),
        RefClass::NotAReference
    ),
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "master-page"),
        (STYLE_NAMESPACE, "display-name"),
        RefClass::NotAReference
    ),
];

/// Whether this attribute's value shape is a **list** according to the pinned schema.
///
/// The source of truth is the pinned RelaxNG attribute type: `styleNameRefs`
/// is defined as an `rng:list` of `NCName` (so whitespace splits it into
/// multiple references), while `styleNameRef` is defined as a single
/// `NCName` or empty (so the **whole value** is one reference — `"A B"` is
/// one non-conformant name, not two references). Splitting on whitespace at
/// a single-valued position manufactures phantom references, which is
/// exactly the bug an earlier version of this function had.
///
/// The `styleNameRefs` attribute set is **identical** across the three
/// pinned schema versions (1.2/1.3/1.4) and is exactly the four attributes
/// checked below; `list_valued_matches_pinned_schema_style_name_refs_attributes`
/// asserts this by **dynamically parsing all three schemas**, not by
/// transcribing a list by hand.
///
/// **Attributes with no OASIS type (including `loext:*` extension
/// attributes) always take the whole value** — that's a deliberate ruling,
/// not something derived from the schema.
#[doc(hidden)]
pub const fn list_valued(attribute: (&str, &str)) -> bool {
    // `matches!` can't compare `&str` inside a `const fn`, so this is spelled out by hand.
    let (namespace, local) = attribute;
    matches_ns_local(namespace, local, TEXT_NAMESPACE, "class-names")
        || matches_ns_local(namespace, local, DRAW_NAMESPACE, "class-names")
        || matches_ns_local(namespace, local, DRAW_NAMESPACE, "stroke-dash-names")
        || matches_ns_local(namespace, local, PRESENTATION_NAMESPACE, "class-names")
}

const fn matches_ns_local(
    namespace: &str,
    local: &str,
    expect_namespace: &str,
    expect_local: &str,
) -> bool {
    const_str_eq(namespace, expect_namespace) && const_str_eq(local, expect_local)
}

const fn const_str_eq(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// Which style families a classified position **could** reference as an automatic style.
///
/// - `Some(families)` = determined from an **existing asset** or from the
///   table-cell inheritance rule implemented here:
///   [`NODE_SPECS`]'s `StyleRef.family` directly carries which family a
///   position counts as. This covers the `RefClass::NodeRef` positions
///   (the `node-ref` class matches [`NODE_SPECS`]'s refs exactly), while row
///   and column defaults are fixed to `table-cell`.
/// - `None` = **no source of truth exists**. The `RefClass::Chain` and
///   `RefClass::KnownUnread` rows carry no family annotation in the
///   classification table, and nothing else in this repo can derive one.
///   These are treated as **fail-closed**: able to reference any family.
///
/// **Direction of the fail-closed default**: for the rejection-style gate
/// this feeds, `None` means "counted in" means "more likely to be rejected".
/// That is conservative rather than precise — the correct fix would be
/// having the classification table carry a family for every row, which is a
/// larger change than this function makes on its own.
///
/// Pinned by `family_referenceability_covers_gate_domain_and_matches_node_specs`
/// (quantified over all content-side gate-domain rows).
pub(crate) fn referenceable_families(
    element: (&str, &str),
    attribute: (&str, &str),
) -> Option<&'static [&'static str]> {
    if matches!(element, (TABLE_NAMESPACE, "table-row" | "table-column"))
        && attribute == (TABLE_NAMESPACE, "default-cell-style-name")
    {
        return Some(std::slice::from_ref(&"table-cell"));
    }
    let spec = NODE_SPECS.iter().find(|spec| spec.element == element)?;
    spec.refs()
        .find(|style_ref| style_ref.attr == attribute)
        .map(|style_ref| std::slice::from_ref(&style_ref.family))
}

/// Filter predicate: whether this position could reference an automatic style of `family`.
///
/// Indeterminate positions return `true` (fail-closed, see [`referenceable_families`]).
pub(crate) fn position_may_reference_family(
    element: (&str, &str),
    attribute: (&str, &str),
    family: &str,
) -> bool {
    match referenceable_families(element, attribute) {
        Some(families) => families.contains(&family),
        None => true,
    }
}

/// `((element ns, element local), (attribute ns, attribute local), is list-valued)`,
/// as returned by [`gate_positions`].
type GatePosition = (
    (&'static str, &'static str),
    (&'static str, &'static str),
    bool,
);

/// The gate position table: content-side `NodeRef ∪ Chain ∪ KnownUnread`
/// rows that **could reference `family`**, each with its value shape.
///
/// Returns `((element ns, element local), (attribute ns, attribute local), is list-valued)`.
/// Callers use this as a lookup table for a **single** tree walk.
#[doc(hidden)]
pub fn gate_positions(family: &str) -> BTreeSet<GatePosition> {
    STYLE_REFERENCE_SOURCES
        .iter()
        .filter(|source| {
            source.part == CONTENT
                && matches!(
                    source.class,
                    RefClass::NodeRef
                        | RefClass::InheritedCell
                        | RefClass::Chain
                        | RefClass::KnownUnread
                )
                && position_may_reference_family(source.element, source.attribute, family)
        })
        .map(|source| {
            (
                source.element,
                source.attribute,
                list_valued(source.attribute),
            )
        })
        .collect()
}

/// Elements that declare a style name — `style:name` on these elements is a
/// **declaration**, not a reference.
///
/// This is deliberately broad (including list styles and `number:*` data
/// styles). A narrower definition (only `style:style`) would make references
/// to list styles match no declared name at all and become invisible to the
/// scan, which is exactly how the classification table originally missed
/// three triples.
fn declares_style_name(namespace: &str, local: &str) -> bool {
    match namespace {
        STYLE_NAMESPACE => matches!(local, "style" | "page-layout" | "master-page"),
        TEXT_NAMESPACE => local == "list-style",
        NUMBER_NAMESPACE => true,
        _ => false,
    }
}

fn collect_declared_names(xot: &Xot, document: Node, names: &mut BTreeSet<String>) {
    for node in xot.descendants(document) {
        let Some((namespace, local)) = element_name(xot, node) else {
            continue;
        };
        if declares_style_name(&namespace, &local)
            && let Some(value) = attribute(xot, node, STYLE_NAMESPACE, "name")
        {
            names.insert(value.to_owned());
        }
    }
}

#[doc(hidden)]
pub fn classify_reference(
    part: &str,
    element: (&str, &str),
    attribute: (&str, &str),
) -> Option<RefClass> {
    STYLE_REFERENCE_SOURCES
        .iter()
        .find(|source| {
            source.part == part && source.element == element && source.attribute == attribute
        })
        .map(|source| source.class)
}

/// Scan: an unclassified style reference rejects the whole projection.
///
/// **`style:name` itself is never a candidate** — by ODF definition it is
/// always a style's own name declaration, never a reference, and it is
/// exactly where `names` comes from. Without this exclusion, every
/// declaration site would itself show up as an "unclassified reference".
fn reject_unclassified_style_references(
    xot: &Xot,
    document: Node,
    part: &'static str,
    names: &BTreeSet<String>,
    first: &mut Option<(&'static str, String)>,
) {
    for node in xot.descendants(document) {
        let Some((element_namespace, element_local)) = element_name(xot, node) else {
            continue;
        };
        for (name, value) in xot.attributes(node).iter() {
            let (attribute_local, attribute_namespace) = xot.name_ns_str(name);
            if attribute_namespace == STYLE_NAMESPACE && attribute_local == "name" {
                continue; // A declaration site, not a reference.
            }
            if !value.split_whitespace().any(|token| names.contains(token)) {
                continue;
            }
            if classify_reference(
                part,
                (element_namespace.as_str(), element_local.as_str()),
                (attribute_namespace, attribute_local),
            )
            .is_some()
            {
                continue;
            }
            // With multiple unclassified triples, keep the lexicographically
            // smallest one so the rejection is deterministic.
            let locator = format!(
                "{}@{}",
                qualified(&element_namespace, &element_local),
                qualified(attribute_namespace, attribute_local)
            );
            match first {
                Some((current_part, current))
                    if (*current_part, &**current) <= (part, &*locator) => {}
                _ => *first = Some((part, locator)),
            }
        }
    }
}

/// A QName expressed with its canonical prefix; a namespace outside the
/// prefix table keeps its full URI, since that's exactly what needs naming.
fn qualified(namespace: &str, local: &str) -> String {
    match canonical_prefix(namespace) {
        Some(prefix) => format!("{prefix}:{local}"),
        None if namespace == LOEXT_NAMESPACE => format!("loext:{local}"),
        None if namespace.is_empty() => local.to_owned(),
        None => format!("{{{namespace}}}{local}"),
    }
}

const WESTERN_FONT_SIZE: (&str, &str) = (
    "style:text-properties/fo:font-size",
    "style:text-properties/style:font-size-rel",
);
const ASIAN_FONT_SIZE: (&str, &str) = (
    "style:text-properties/style:font-size-asian",
    "style:text-properties/style:font-size-rel-asian",
);
const COMPLEX_FONT_SIZE: (&str, &str) = (
    "style:text-properties/style:font-size-complex",
    "style:text-properties/style:font-size-rel-complex",
);

/// Recognizes the attributes LibreOffice reads a paragraph indent from: the
/// `fo:` and `loext:` spellings of the three indents, the `fo:margin`
/// shorthand, and `style:auto-text-indent`.
fn indent_declaration(namespace: &str, local: &str, value: &str) -> Option<IndentDeclaration> {
    let (prefix, local) = match (namespace, local) {
        (FO_NAMESPACE, "margin") => ("fo", "margin"),
        (FO_NAMESPACE, "margin-left") => ("fo", "margin-left"),
        (FO_NAMESPACE, "margin-right") => ("fo", "margin-right"),
        (FO_NAMESPACE, "text-indent") => ("fo", "text-indent"),
        (LOEXT_NAMESPACE, "margin-left") => ("loext", "margin-left"),
        (LOEXT_NAMESPACE, "margin-right") => ("loext", "margin-right"),
        (LOEXT_NAMESPACE, "text-indent") => ("loext", "text-indent"),
        (STYLE_NAMESPACE, "auto-text-indent") => ("style", "auto-text-indent"),
        _ => return None,
    };
    Some(IndentDeclaration {
        local,
        prefix,
        attribute: format!("style:paragraph-properties/{prefix}:{local}"),
        value: value.to_owned(),
    })
}

/// Whether list-level indents may replace the style's: the paragraph sits in a
/// list, is a heading with an outline level, or its style chain assigns a list style.
fn numbering_may_apply(xot: &Xot, node: Node, chain: &[ChainLevel]) -> bool {
    let in_list = xot.ancestors(node).any(|ancestor| {
        is_element(xot, ancestor, TEXT_NAMESPACE, "list-item")
            || is_element(xot, ancestor, TEXT_NAMESPACE, "list-header")
            || is_element(xot, ancestor, TEXT_NAMESPACE, "numbered-paragraph")
    });
    let outline = is_element(xot, node, TEXT_NAMESPACE, "h")
        && attribute(xot, node, TEXT_NAMESPACE, "outline-level").is_some();
    let list_style = chain
        .iter()
        .find_map(|level| level.list_style_name.as_deref())
        .is_some_and(|name| !name.is_empty());
    in_list || outline || list_style
}

fn effective_indents(
    chain: &[ChainLevel],
    computed: &BTreeMap<String, ComputedStyleProperty>,
    numbering: bool,
) -> EffectiveIndents {
    EffectiveIndents {
        margin_left: resolve_indent(chain, computed, "margin-left", numbering),
        // List levels never set the right margin.
        margin_right: resolve_indent(chain, computed, "margin-right", false),
        text_indent: resolve_indent(chain, computed, "text-indent", numbering),
    }
}

fn resolve_indent(
    chain: &[ChainLevel],
    computed: &BTreeMap<String, ComputedStyleProperty>,
    local: &str,
    numbering: bool,
) -> EffectiveIndent {
    let found = chain.iter().enumerate().find_map(|(index, level)| {
        let value = level_declaration(level, local);
        let auto = if local == "text-indent" {
            level_declaration(level, "auto-text-indent")
        } else {
            None
        };
        (value.is_some() || auto.is_some()).then_some((index, level, value, auto))
    });
    let source = found.and_then(|(index, level, value, auto)| {
        value.or(auto).map(|declaration| IndentSource {
            attribute: declaration.attribute.clone(),
            value: declaration.value.clone(),
            style: level.style.clone(),
            level: index,
        })
    });
    let outcome = match found {
        _ if numbering => Err("NUMBERING_MAY_APPLY"),
        None => Ok(0),
        Some((_, _, _, Some(auto))) if auto.value == "true" => Err("AUTO_TEXT_INDENT"),
        Some((_, _, Some(value), _)) => indent_centipoints(&value.value, computed),
        // Only `style:auto-text-indent="false"`: the indent is reset.
        Some(_) => Ok(0),
    };
    match outcome {
        Ok(centipoints) => EffectiveIndent {
            centipoints: Some(centipoints),
            source,
            unresolved: None,
        },
        Err(reason) => EffectiveIndent {
            centipoints: None,
            source,
            unresolved: Some(reason.to_owned()),
        },
    }
}

/// The declaration LibreOffice takes `local` from on one style, if any.
///
/// Its import ignores an `fo:` indent in a font-relative unit and a
/// `style:auto-text-indent` other than `true`/`false`, as if they were absent.
/// Among the rest, the later of `fo:` and `loext:` wins, except that `fo:margin`
/// stands in for a missing `fo:margin-left`/`fo:margin-right` and then takes
/// precedence over `loext:` in either order.
fn level_declaration<'a>(level: &'a ChainLevel, local: &str) -> Option<&'a IndentDeclaration> {
    fn imported(declaration: &IndentDeclaration) -> bool {
        match declaration.prefix {
            "fo" => !split_length(&declaration.value)
                .is_some_and(|(_, unit)| matches!(unit, "ic" | "em")),
            "style" => matches!(declaration.value.as_str(), "true" | "false"),
            _ => true,
        }
    }
    let specific: Vec<&IndentDeclaration> = level
        .indents
        .iter()
        .filter(|declaration| declaration.local == local && imported(declaration))
        .collect();
    if matches!(local, "margin-left" | "margin-right")
        && !specific
            .iter()
            .any(|declaration| declaration.prefix == "fo")
        && let Some(shorthand) = level
            .indents
            .iter()
            .find(|declaration| declaration.local == "margin" && imported(declaration))
    {
        return Some(shorthand);
    }
    specific.last().copied()
}

fn indent_centipoints(
    value: &str,
    computed: &BTreeMap<String, ComputedStyleProperty>,
) -> std::result::Result<i64, &'static str> {
    let (number, unit) = split_length(value).ok_or("VALUE_UNSUPPORTED")?;
    let points = match unit {
        "%" => return Err("RELATIVE_VALUE"),
        "ic" => number * font_size(computed, ASIAN_FONT_SIZE)?,
        "em" => {
            let western = font_size(computed, WESTERN_FONT_SIZE)?;
            let asian = font_size(computed, ASIAN_FONT_SIZE)?;
            let complex = font_size(computed, COMPLEX_FONT_SIZE)?;
            if to_centipoints(western) != to_centipoints(asian)
                || to_centipoints(western) != to_centipoints(complex)
            {
                return Err("SCRIPT_DEPENDENT");
            }
            number * western
        }
        _ => absolute_points(number, unit).ok_or("VALUE_UNSUPPORTED")?,
    };
    Ok(to_centipoints(points))
}

/// An absolute font size from the computed chain. A percentage, or a
/// `style:font-size-rel*` offset, is not resolved.
fn font_size(
    computed: &BTreeMap<String, ComputedStyleProperty>,
    (size_key, relative_key): (&str, &str),
) -> std::result::Result<f64, &'static str> {
    if computed.contains_key(relative_key) {
        return Err("FONT_SIZE_UNRESOLVED");
    }
    computed
        .get(size_key)
        .and_then(|property| split_length(&property.value))
        .and_then(|(number, unit)| absolute_points(number, unit))
        .ok_or("FONT_SIZE_UNRESOLVED")
}

/// Splits a value such as `-0.5cm`, `2.08ic` or `50%` into its number and unit.
fn split_length(value: &str) -> Option<(f64, &str)> {
    let at = value.find(|c: char| c.is_ascii_alphabetic() || c == '%')?;
    let (number, unit) = value.split_at(at);
    let digits = number.trim_start_matches(['-', '+']);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    number
        .parse::<f64>()
        .ok()
        .filter(|number| number.is_finite())
        .map(|number| (number, unit))
}

fn absolute_points(number: f64, unit: &str) -> Option<f64> {
    let factor = match unit {
        "pt" => 1.0,
        "pc" => 12.0,
        "in" => 72.0,
        "cm" => 72.0 / 2.54,
        "mm" => 72.0 / 25.4,
        "px" => 0.75,
        _ => return None,
    };
    Some(number * factor)
}

fn to_centipoints(points: f64) -> i64 {
    (points * 100.0).round() as i64
}

struct Walker<'a> {
    xot: &'a Xot,
    db: &'a StyleDb,
    control: &'a ExecutionControl,
    presentation: bool,
    cell_defaults: &'a HashMap<Node, String>,
    chain_stats: ChainStats,
    skipped_unmapped: usize,
    nodes: Vec<ProjectionNode>,
}

#[derive(Clone, Copy, Default)]
struct WalkContext<'a> {
    shape_style: Option<&'a str>,
    frame_style: Option<&'a str>,
}

impl Walker<'_> {
    /// Shape and frame styles apply only to descendants. Entering another
    /// shape replaces its text context; entering a frame also begins a new
    /// presentation-style context.
    fn walk(
        &mut self,
        parent: Node,
        path: &mut Vec<usize>,
        context: WalkContext<'_>,
    ) -> Result<()> {
        let xot = self.xot;
        for (index, child) in element_children(xot, parent).into_iter().enumerate() {
            self.control.check()?;
            path.push(index);
            let name = element_name(xot, child);
            if let Some((namespace, local)) = name.as_ref()
                && let Some(spec) = node_spec(namespace, local)
            {
                let node = self.project_node(child, path, spec, context)?;
                self.nodes.push(node);
            }
            let mut inner = context;
            if let Some((namespace, local)) = name.as_ref()
                && is_shape_text_style_carrier((namespace, local))
            {
                if let Some(style) = attribute(xot, child, DRAW_NAMESPACE, "text-style-name") {
                    inner.shape_style = Some(style);
                }
                if self.presentation {
                    inner.frame_style = None;
                    if is_element(xot, child, DRAW_NAMESPACE, "frame") {
                        inner.frame_style =
                            attribute(xot, child, PRESENTATION_NAMESPACE, "style-name");
                    }
                }
            }
            self.walk(child, path, inner)?;
            path.pop();
        }
        Ok(())
    }

    fn project_node(
        &mut self,
        node: Node,
        path: &[usize],
        spec: &'static NodeSpec,
        context: WalkContext<'_>,
    ) -> Result<ProjectionNode> {
        let address = format_address(path)?;
        let mut text = String::new();
        collect_text(self.xot, node, &mut text);
        let excerpt: String = text.chars().take(EXCERPT_CHARS).collect();

        let (style_namespace, style_local) = spec.primary.attr;
        let style_name = effective_style_reference(
            self.presentation,
            (style_namespace, style_local),
            attribute(self.xot, node, style_namespace, style_local),
        )
        .map(str::to_owned)
        .or_else(|| self.cell_defaults.get(&node).cloned());
        if let Some(name) = style_name.as_deref()
            && !is_semantic_name(name)
        {
            // Not representable as the consumer's `expectedStyleName`: don't produce a misleading address.
            return Err(projection_error("PROJECTION_STYLE_NAME_UNREPRESENTABLE"));
        }

        // The family comes from the spec table, so there's no `if let Some(family)`
        // branch here — "a node with no computed set" isn't representable in the type.
        let mut computed: BTreeMap<String, ComputedStyleProperty> = BTreeMap::new();
        let shape_layer = match context.shape_style {
            Some(name) if spec.primary.family == PARAGRAPH_FAMILY => Some(name),
            _ => None,
        };
        let frame_layer = match context.frame_style {
            Some(name) if spec.primary.family == PARAGRAPH_FAMILY => Some(name),
            _ => None,
        };
        let segments = [
            StyleSegment {
                family: spec.primary.family,
                start: style_name.as_deref(),
            },
            StyleSegment {
                family: PARAGRAPH_FAMILY,
                start: shape_layer,
            },
            StyleSegment {
                family: "presentation",
                start: frame_layer,
            },
        ];
        let chain = resolve_chain(
            self.db,
            spec.primary.family,
            &segments,
            &mut self.chain_stats,
        )?;
        for (level, chain_level) in chain.iter().enumerate() {
            for (props_name, attr_name, value) in &chain_level.properties {
                let key = format!("{props_name}/{attr_name}");
                // Whichever entry closer in the chain is inserted first wins (override rule).
                computed
                    .entry(key.clone())
                    .or_insert_with(|| ComputedStyleProperty {
                        property_key: key,
                        value: value.clone(),
                        style: chain_level.style.clone(),
                        file: chain_level.file.to_owned(),
                        level,
                        origin: chain_level.origin.to_owned(),
                    });
            }
        }

        let effective_indents = (spec.primary.family == PARAGRAPH_FAMILY).then(|| {
            let numbering = numbering_may_apply(self.xot, node, &chain);
            effective_indents(&chain, &computed, numbering)
        });

        Ok(ProjectionNode {
            address,
            kind: spec.kind.to_owned(),
            excerpt,
            outline_level: attribute(self.xot, node, TEXT_NAMESPACE, "outline-level")
                .map(str::to_owned),
            style_name,
            computed_properties: computed.into_values().collect(),
            effective_indents,
        })
    }
}

fn parse_part(bytes: &[u8], control: &ExecutionControl) -> Result<(Xot, Node)> {
    preflight_xml(bytes, control)?;
    let text =
        std::str::from_utf8(bytes).map_err(|_| projection_error("XML_ENCODING_UNSUPPORTED"))?;
    let mut xot = Xot::new();
    let document = xot
        .parse(text)
        .map_err(|_| projection_error("XML_TREE_PARSE_FAILED"))?;
    Ok((xot, document))
}

/// Project a text- or presentation-family document.
///
/// Read-only. `content_xml` supplies structure and automatic styles;
/// `styles_xml` supplies common styles and default-styles. Output nodes
/// follow document order and properties are sorted lexicographically by key,
/// so the same input always produces the same output.
///
/// Text documents retain their existing fail-closed boundary because Writer
/// also has a table-level default that this projection does not model.
fn reject_text_cell_default_styles(xot: &Xot, document: Node) -> Result<()> {
    for node in xot.descendants(document) {
        let Some((namespace, local)) = element_name(xot, node) else {
            continue;
        };
        if namespace == TABLE_NAMESPACE
            && (local == "table-column" || local == "table-row")
            && attribute(xot, node, TABLE_NAMESPACE, "default-cell-style-name").is_some()
        {
            return Err(projection_error(
                "PROJECTION_UNSUPPORTED_CELL_DEFAULT_STYLE",
            ));
        }
    }
    Ok(())
}

fn repeated_count(xot: &Xot, node: Node, local: &str) -> usize {
    attribute(xot, node, TABLE_NAMESPACE, local)
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(1)
}

fn collect_table_columns(
    xot: &Xot,
    parent: Node,
    position: &mut usize,
    defaults: &mut Vec<(usize, usize, String)>,
) {
    for child in element_children(xot, parent) {
        if is_element(xot, child, TABLE_NAMESPACE, "table-column") {
            let start = *position;
            *position =
                position.saturating_add(repeated_count(xot, child, "number-columns-repeated"));
            if let Some(style) = attribute(xot, child, TABLE_NAMESPACE, "default-cell-style-name")
                && !style.is_empty()
            {
                defaults.push((start, *position, style.to_owned()));
            }
        } else if [
            "table-header-columns",
            "table-columns",
            "table-column-group",
        ]
        .into_iter()
        .any(|local| is_element(xot, child, TABLE_NAMESPACE, local))
        {
            collect_table_columns(xot, child, position, defaults);
        }
    }
}

fn collect_table_rows(xot: &Xot, parent: Node, rows: &mut Vec<Node>) {
    for child in element_children(xot, parent) {
        if is_element(xot, child, TABLE_NAMESPACE, "table-row") {
            rows.push(child);
        } else if ["table-header-rows", "table-rows", "table-row-group"]
            .into_iter()
            .any(|local| is_element(xot, child, TABLE_NAMESPACE, local))
        {
            collect_table_rows(xot, child, rows);
        }
    }
}

/// Compute the style name that an explicit `table:style-name` would carry
/// for every inheriting presentation cell. Resolution of that name remains
/// on the existing cell-style path in `project_node()`.
fn presentation_cell_defaults(
    xot: &Xot,
    body_root: Node,
    control: &ExecutionControl,
) -> Result<HashMap<Node, String>> {
    let mut effective = HashMap::new();
    for table in xot
        .descendants(body_root)
        .filter(|node| is_element(xot, *node, TABLE_NAMESPACE, "table"))
    {
        control.check()?;
        let mut columns = Vec::new();
        let mut column_position = 0usize;
        collect_table_columns(xot, table, &mut column_position, &mut columns);

        let mut rows = Vec::new();
        collect_table_rows(xot, table, &mut rows);
        let mut nearest_carried_row_default: Option<&str> = None;
        for row in rows {
            control.check()?;
            let row_attribute = attribute(xot, row, TABLE_NAMESPACE, "default-cell-style-name");
            if let Some(value) = row_attribute {
                nearest_carried_row_default = (!value.is_empty()).then_some(value);
            } else if nearest_carried_row_default.is_some()
                && element_children(xot, row).into_iter().any(|cell| {
                    is_element(xot, cell, TABLE_NAMESPACE, "table-cell")
                        && attribute(xot, cell, TABLE_NAMESPACE, "style-name").is_none()
                })
            {
                return Err(projection_error("PROJECTION_AMBIGUOUS_CARRIED_ROW_DEFAULT"));
            }

            let row_default = row_attribute.filter(|value| !value.is_empty());
            let mut position = 0usize;
            for cell in element_children(xot, row) {
                let ordinary = is_element(xot, cell, TABLE_NAMESPACE, "table-cell");
                let covered = is_element(xot, cell, TABLE_NAMESPACE, "covered-table-cell");
                if !ordinary && !covered {
                    continue;
                }
                if ordinary
                    && attribute(xot, cell, TABLE_NAMESPACE, "style-name").is_none()
                    && let Some(style) = row_default.or_else(|| {
                        columns
                            .iter()
                            .find(|(start, end, _)| *start <= position && position < *end)
                            .map(|(_, _, style)| style.as_str())
                    })
                {
                    effective.insert(cell, style.to_owned());
                }
                position =
                    position.saturating_add(repeated_count(xot, cell, "number-columns-repeated"));
            }
        }
    }
    Ok(effective)
}

fn reject_drawing_page_text_styles(xot: &Xot, document: Node) -> Result<()> {
    for node in xot.descendants(document) {
        if !is_element(xot, node, STYLE_NAMESPACE, "style")
            || attribute(xot, node, STYLE_NAMESPACE, "family") != Some("drawing-page")
        {
            continue;
        }
        if element_children(xot, node).into_iter().any(|child| {
            is_element(xot, child, STYLE_NAMESPACE, "text-properties")
                || is_element(xot, child, STYLE_NAMESPACE, "paragraph-properties")
        }) {
            return Err(projection_error(
                "PROJECTION_UNSUPPORTED_DRAWING_PAGE_TEXT_STYLE",
            ));
        }
    }
    Ok(())
}

/// The document family and the element that holds its body content.
///
/// A family node is meaningful only as the sole direct family child of the
/// document's direct office:body. Searching all descendants would let
/// unrelated nested markup replace the subtree that is actually read.
fn document_body(xot: &Xot, document: Node) -> Result<(&'static str, Node)> {
    let root = xot
        .children(document)
        .find(|node| xot.element(*node).is_some())
        .filter(|node| is_element(xot, *node, OFFICE_NAMESPACE, "document-content"))
        .ok_or_else(|| projection_error("PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED"))?;
    let bodies: Vec<Node> = xot
        .children(root)
        .filter(|node| is_element(xot, *node, OFFICE_NAMESPACE, "body"))
        .collect();
    let [body] = bodies[..] else {
        return Err(projection_error("PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED"));
    };
    let families: Vec<(&'static str, Node)> = xot
        .children(body)
        .filter_map(|node| {
            [
                "text",
                "spreadsheet",
                "presentation",
                "drawing",
                "chart",
                "image",
                "database",
            ]
            .into_iter()
            .find(|family| is_element(xot, node, OFFICE_NAMESPACE, family))
            .map(|family| (family, node))
        })
        .collect();
    let [family] = families[..] else {
        return Err(projection_error("PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED"));
    };
    Ok(family)
}

/// Sort both parts' style definitions into one [`StyleDb`]: `styles.xml`
/// first, then `content.xml`.
fn build_style_db(
    content_xot: &Xot,
    content_document: Node,
    styles_xot: &Xot,
    styles_document: Node,
) -> StyleDb {
    let mut db = StyleDb::default();
    collect_styles(styles_xot, styles_document, "styles.xml", &mut db);
    collect_styles(content_xot, content_document, "content.xml", &mut db);
    db
}

pub fn project_text_document(
    content_xml: &[u8],
    styles_xml: &[u8],
    control: &ExecutionControl,
) -> Result<DocumentProjection> {
    let (content_xot, content_document) = parse_part(content_xml, control)?;
    let (styles_xot, styles_document) = parse_part(styles_xml, control)?;
    control.check()?;

    let (document_family @ ("text" | "presentation"), body_root) =
        document_body(&content_xot, content_document)?
    else {
        return Err(projection_error("PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED"));
    };

    let cell_defaults = if document_family == "presentation" {
        let defaults = presentation_cell_defaults(&content_xot, body_root, control)?;
        reject_drawing_page_text_styles(&content_xot, content_document)?;
        reject_drawing_page_text_styles(&styles_xot, styles_document)?;
        defaults
    } else {
        reject_text_cell_default_styles(&content_xot, content_document)?;
        HashMap::new()
    };

    // An unclassified style reference rejects the whole projection. This runs
    // before building the StyleDb, because the question it asks — "does this
    // document have a reference source we don't handle?" — is independent of
    // how resolution turns out.
    let mut declared: BTreeSet<String> = BTreeSet::new();
    collect_declared_names(&content_xot, content_document, &mut declared);
    collect_declared_names(&styles_xot, styles_document, &mut declared);
    let mut first_unclassified: Option<(&'static str, String)> = None;
    reject_unclassified_style_references(
        &content_xot,
        content_document,
        CONTENT,
        &declared,
        &mut first_unclassified,
    );
    reject_unclassified_style_references(
        &styles_xot,
        styles_document,
        STYLES,
        &declared,
        &mut first_unclassified,
    );
    if let Some((part, locator)) = first_unclassified {
        return Err(PackageError::new(
            Diagnostic::error("PROJECTION_UNCLASSIFIED_STYLE_REFERENCE")
                .part(part)
                .detail(locator),
        ));
    }
    control.check()?;

    let db = build_style_db(&content_xot, content_document, &styles_xot, styles_document);

    let skipped_unmapped = db
        .auto_content
        .values()
        .chain(
            (document_family == "presentation")
                .then_some(db.auto_styles.values())
                .into_iter()
                .flatten(),
        )
        .chain(db.common.values())
        .chain(db.defaults.values())
        .map(|def| def.skipped)
        .sum();

    let mut walker = Walker {
        xot: &content_xot,
        db: &db,
        control,
        presentation: document_family == "presentation",
        cell_defaults: &cell_defaults,
        chain_stats: ChainStats::default(),
        skipped_unmapped,
        nodes: Vec::new(),
    };
    let mut path = Vec::new();
    walker.walk(body_root, &mut path, WalkContext::default())?;

    let stats = ProjectionStats {
        node_count: walker.nodes.len(),
        auto_content_styles: db.auto_content.len(),
        common_styles: db.common.len(),
        default_styles: db.defaults.len(),
        skipped_master_styles: db.skipped_master_styles,
        unresolved_style_refs: walker.chain_stats.unresolved.iter().cloned().collect(),
        style_cycles: walker.chain_stats.cycles,
        skipped_unmapped_properties: walker.skipped_unmapped,
    };

    Ok(DocumentProjection {
        document_family: document_family.to_owned(),
        nodes: walker.nodes,
        stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Read;
    use std::path::{Path, PathBuf};

    use odf_relaxng::{OdfVersion, SchemaCatalog, SchemaRole};
    use zip::ZipArchive;

    fn control() -> ExecutionControl {
        ExecutionControl::new(std::time::Duration::from_secs(30))
    }

    fn fixture_parts(name: &str) -> (Vec<u8>, Vec<u8>) {
        // Some fixtures live in `fixtures/projection/`; the rest are in the corpus.
        let directory = if name.starts_with("PROJECTION-") {
            "fixtures/projection"
        } else {
            "fixtures/styles/corpus"
        };
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(directory)
            .join(name);
        let mut archive = ZipArchive::new(fs::File::open(path).unwrap()).unwrap();
        let mut content = Vec::new();
        archive
            .by_name("content.xml")
            .unwrap()
            .read_to_end(&mut content)
            .unwrap();
        let mut styles = Vec::new();
        archive
            .by_name("styles.xml")
            .unwrap()
            .read_to_end(&mut styles)
            .unwrap();
        (content, styles)
    }

    fn project(name: &str) -> DocumentProjection {
        let (content, styles) = fixture_parts(name);
        project_text_document(&content, &styles, &control()).unwrap()
    }

    const FIXTURES: [&str; 3] = [
        "STYLES-ODT-AUTOMATIC.odt",
        "STYLES-ODT-CONVERTED-LIKE.odt",
        "STYLES-ODT-STYLE-CHAIN.odt",
    ];

    // ---- Projection family expansion ----

    fn try_project(name: &str) -> Result<DocumentProjection> {
        let (content, styles) = fixture_parts(name);
        project_text_document(&content, &styles, &control())
    }

    // ---- Pinning tests for the three buckets' registration domain, win rule, and cross-bucket lookup order ----
    //
    // These pin the resolution rules that were established as a contract.
    // Before that, this choice had **no test coverage at all** — the repo's
    // parseable fixtures had zero duplicate keys, so "every test passes" was
    // never evidence that this choice had no contractual consequences; it
    // just meant no input had ever exercised it.

    const K2_NS: &str = concat!(
        r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
        r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
        r#" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#,
        r#" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0""#,
    );

    fn k2_styles(body: &str) -> String {
        let ns = K2_NS;
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-styles{ns}>{body}</office:document-styles>"#
        )
    }

    fn k2_content(body: &str) -> String {
        let ns = K2_NS;
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content{ns}>{body}</office:document-content>"#
        )
    }

    fn k2_text_align(projection: &DocumentProjection) -> Vec<&str> {
        projection.nodes[0]
            .computed_properties
            .iter()
            .filter(|property| property.property_key.ends_with(":text-align"))
            .map(|property| property.value.as_str())
            .collect()
    }

    // ---- Effective indents ----
    //
    // The expected values mirror LibreOffice 26.2 renderings of the same styles.

    const INDENT_NS: &str = concat!(
        r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
        r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
        r#" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#,
        r#" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0""#,
        r#" xmlns:loext="urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0""#,
    );

    /// The default paragraph style sets 12pt in all three scripts.
    fn indent_projection(common: &str, automatic: &str, text: &str) -> DocumentProjection {
        let ns = INDENT_NS;
        let styles = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-styles{ns}><office:styles><style:default-style style:family="paragraph"><style:text-properties fo:font-size="12pt" style:font-size-asian="12pt" style:font-size-complex="12pt"/></style:default-style>{common}</office:styles></office:document-styles>"#
        );
        let content = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content{ns}><office:automatic-styles>{automatic}</office:automatic-styles><office:body><office:text>{text}</office:text></office:body></office:document-content>"#
        );
        project_text_document(content.as_bytes(), styles.as_bytes(), &control()).unwrap()
    }

    fn indents_of(node: &ProjectionNode) -> &EffectiveIndents {
        node.effective_indents
            .as_ref()
            .unwrap_or_else(|| panic!("{} carries no effective indents", node.address))
    }

    fn unresolved_reason(indent: &EffectiveIndent) -> Option<&str> {
        assert_eq!(indent.centipoints, None, "{indent:?}");
        indent.unresolved.as_deref()
    }

    #[test]
    fn effective_indents_convert_loext_font_relative_units_to_points() {
        let projection = indent_projection(
            "",
            r#"<style:style style:name="P1" style:family="paragraph"><style:paragraph-properties fo:line-height="0.423cm" style:auto-text-indent="false" loext:margin-left="2.08ic" loext:text-indent="-2.08ic"/></style:style>"#,
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        let node = &projection.nodes[0];
        let indents = indents_of(node);
        assert_eq!(indents.margin_left.centipoints, Some(2496));
        assert_eq!(indents.text_indent.centipoints, Some(-2496));
        assert_eq!(
            indents.margin_left.source,
            Some(IndentSource {
                attribute: "style:paragraph-properties/loext:margin-left".to_owned(),
                value: "2.08ic".to_owned(),
                style: "P1".to_owned(),
                level: 0,
            })
        );
        assert_eq!(
            indents.margin_right,
            EffectiveIndent {
                centipoints: Some(0),
                source: None,
                unresolved: None,
            }
        );
        // The loext attributes themselves stay out of computedProperties and
        // are still counted as skipped.
        assert!(
            node.computed_properties
                .iter()
                .all(|property| !property.property_key.contains("loext"))
        );
        assert_eq!(projection.stats.skipped_unmapped_properties, 2);

        let json = serde_json::to_value(node).unwrap();
        assert_eq!(
            json["effectiveIndents"]["marginLeft"]["pt"],
            serde_json::json!(24.96)
        );
        assert_eq!(
            json["effectiveIndents"]["marginRight"],
            serde_json::json!({"pt": 0.0, "source": null})
        );
        let round_trip: ProjectionNode = serde_json::from_value(json).unwrap();
        assert_eq!(&round_trip, node);
    }

    #[test]
    fn the_later_of_the_fo_and_loext_attributes_on_one_element_wins() {
        let projection = indent_projection(
            "",
            concat!(
                r#"<style:style style:name="A" style:family="paragraph"><style:paragraph-properties fo:margin-left="2cm" loext:margin-left="0ic"/></style:style>"#,
                r#"<style:style style:name="B" style:family="paragraph"><style:paragraph-properties loext:margin-left="0ic" fo:margin-left="2cm"/></style:style>"#,
            ),
            r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#,
        );
        let first = &indents_of(&projection.nodes[0]).margin_left;
        assert_eq!(first.centipoints, Some(0));
        assert_eq!(
            first.source.as_ref().unwrap().attribute,
            "style:paragraph-properties/loext:margin-left"
        );
        let second = &indents_of(&projection.nodes[1]).margin_left;
        assert_eq!(second.centipoints, Some(5669));
        assert_eq!(
            second.source.as_ref().unwrap().attribute,
            "style:paragraph-properties/fo:margin-left"
        );
    }

    #[test]
    fn the_nearest_style_declaring_an_indent_supplies_all_of_it() {
        let projection = indent_projection(
            r#"<style:style style:name="Parent" style:family="paragraph"><style:paragraph-properties loext:margin-left="4ic" fo:text-indent="1cm" fo:margin-right="0.5in"/></style:style>"#,
            r#"<style:style style:name="P1" style:family="paragraph" style:parent-style-name="Parent"><style:paragraph-properties fo:margin-left="1cm" style:auto-text-indent="false"/></style:style>"#,
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        let indents = indents_of(&projection.nodes[0]);
        // The child's fo value, not the parent's loext one.
        assert_eq!(indents.margin_left.centipoints, Some(2835));
        // The child declares only auto-text-indent, which resets the indent.
        assert_eq!(indents.text_indent.centipoints, Some(0));
        let source = indents.text_indent.source.as_ref().unwrap();
        assert_eq!(
            (
                source.attribute.as_str(),
                source.value.as_str(),
                source.level
            ),
            (
                "style:paragraph-properties/style:auto-text-indent",
                "false",
                0
            )
        );
        // Inherited from the parent.
        assert_eq!(indents.margin_right.centipoints, Some(3600));
        assert_eq!(indents.margin_right.source.as_ref().unwrap().level, 1);
    }

    #[test]
    fn indents_that_cannot_be_resolved_report_why() {
        let projection = indent_projection(
            r#"<style:style style:name="WithList" style:family="paragraph" style:list-style-name="L1"><style:paragraph-properties fo:margin-left="1cm"/></style:style>"#,
            concat!(
                r#"<style:style style:name="Pct" style:family="paragraph"><style:paragraph-properties fo:margin-left="50%"/></style:style>"#,
                r#"<style:style style:name="Auto" style:family="paragraph"><style:paragraph-properties fo:text-indent="1cm" style:auto-text-indent="true"/></style:style>"#,
                r#"<style:style style:name="Em" style:family="paragraph"><style:paragraph-properties loext:margin-left="2em"/><style:text-properties style:font-size-asian="20pt"/></style:style>"#,
                r#"<style:style style:name="EmEqual" style:family="paragraph"><style:paragraph-properties loext:margin-left="2em"/></style:style>"#,
                r#"<style:style style:name="IcRelative" style:family="paragraph"><style:paragraph-properties loext:margin-left="2ic"/><style:text-properties style:font-size-asian="150%"/></style:style>"#,
                r#"<style:style style:name="Unparsed" style:family="paragraph"><style:paragraph-properties fo:margin-left="1e2pt"/></style:style>"#,
                r#"<style:style style:name="Plain" style:family="paragraph"><style:paragraph-properties fo:margin-left="1cm" fo:margin-right="1cm"/></style:style>"#,
                r#"<style:style style:name="NoList" style:family="paragraph" style:parent-style-name="WithList" style:list-style-name=""/>"#,
            ),
            concat!(
                r#"<text:p text:style-name="Pct">0</text:p>"#,
                r#"<text:p text:style-name="Auto">1</text:p>"#,
                r#"<text:p text:style-name="Em">2</text:p>"#,
                r#"<text:p text:style-name="EmEqual">3</text:p>"#,
                r#"<text:p text:style-name="IcRelative">4</text:p>"#,
                r#"<text:p text:style-name="Unparsed">5</text:p>"#,
                r#"<text:list><text:list-item><text:p text:style-name="Plain">6</text:p></text:list-item></text:list>"#,
                r#"<text:h text:style-name="Plain" text:outline-level="1">7</text:h>"#,
                r#"<text:p text:style-name="WithList">8</text:p>"#,
                r#"<text:p text:style-name="NoList">9</text:p>"#,
                r#"<text:p text:style-name="Plain"><text:span>10</text:span></text:p>"#,
            ),
        );
        let nodes = &projection.nodes;
        assert_eq!(
            unresolved_reason(&indents_of(&nodes[0]).margin_left),
            Some("RELATIVE_VALUE")
        );
        assert_eq!(
            unresolved_reason(&indents_of(&nodes[1]).text_indent),
            Some("AUTO_TEXT_INDENT")
        );
        assert_eq!(
            unresolved_reason(&indents_of(&nodes[2]).margin_left),
            Some("SCRIPT_DEPENDENT")
        );
        assert_eq!(indents_of(&nodes[3]).margin_left.centipoints, Some(2400));
        assert_eq!(
            unresolved_reason(&indents_of(&nodes[4]).margin_left),
            Some("FONT_SIZE_UNRESOLVED")
        );
        assert_eq!(
            unresolved_reason(&indents_of(&nodes[5]).margin_left),
            Some("VALUE_UNSUPPORTED")
        );
        for index in [6, 7, 8] {
            let indents = indents_of(&nodes[index]);
            assert_eq!(
                unresolved_reason(&indents.margin_left),
                Some("NUMBERING_MAY_APPLY")
            );
            assert_eq!(
                unresolved_reason(&indents.text_indent),
                Some("NUMBERING_MAY_APPLY")
            );
        }
        // Numbering never sets the right margin.
        assert_eq!(indents_of(&nodes[6]).margin_right.centipoints, Some(2835));
        // An empty list style name nearer in the chain switches numbering off.
        assert_eq!(indents_of(&nodes[9]).margin_left.centipoints, Some(2835));
        assert_eq!(nodes[11].kind, "span");
        assert_eq!(nodes[11].effective_indents, None);
    }

    /// What LibreOffice's import ignores, and the `fo:margin` shorthand,
    /// decide which declaration counts. Each expectation is the rendered
    /// offset of the same style.
    #[test]
    fn libreoffice_import_rules_decide_which_declaration_counts() {
        fn left(indents: &EffectiveIndents) -> &EffectiveIndent {
            &indents.margin_left
        }
        fn right(indents: &EffectiveIndents) -> &EffectiveIndent {
            &indents.margin_right
        }
        fn first_line(indents: &EffectiveIndents) -> &EffectiveIndent {
            &indents.text_indent
        }
        let projection = indent_projection(
            concat!(
                r#"<style:style style:name="ParentMargin" style:family="paragraph"><style:paragraph-properties fo:margin-left="1cm"/></style:style>"#,
                r#"<style:style style:name="ParentIndent" style:family="paragraph"><style:paragraph-properties fo:text-indent="1cm"/></style:style>"#,
                r#"<style:style style:name="ParentAuto" style:family="paragraph"><style:paragraph-properties fo:text-indent="1cm" style:auto-text-indent="true"/></style:style>"#,
            ),
            concat!(
                r#"<style:style style:name="S0" style:family="paragraph"><style:paragraph-properties fo:margin="1cm"/></style:style>"#,
                r#"<style:style style:name="S1" style:family="paragraph"><style:paragraph-properties fo:margin-left="2cm" fo:margin="1cm"/></style:style>"#,
                r#"<style:style style:name="S2" style:family="paragraph"><style:paragraph-properties loext:margin-left="1ic" fo:margin="1cm"/></style:style>"#,
                r#"<style:style style:name="S3" style:family="paragraph"><style:paragraph-properties fo:margin="1cm" loext:margin-left="1ic"/></style:style>"#,
                r#"<style:style style:name="S4" style:family="paragraph"><style:paragraph-properties fo:margin-left="2ic" fo:margin="1cm"/></style:style>"#,
                r#"<style:style style:name="S5" style:family="paragraph"><style:paragraph-properties loext:margin-left="1ic" fo:margin-left="2ic"/></style:style>"#,
                r#"<style:style style:name="S6" style:family="paragraph"><style:paragraph-properties fo:margin-left="2cm" loext:margin-left="1ic" fo:margin="1cm"/></style:style>"#,
                r#"<style:style style:name="S7" style:family="paragraph" style:parent-style-name="ParentMargin"><style:paragraph-properties fo:margin-left="2ic"/></style:style>"#,
                r#"<style:style style:name="S8" style:family="paragraph" style:parent-style-name="ParentIndent"><style:paragraph-properties fo:text-indent="2em"/></style:style>"#,
                r#"<style:style style:name="S9" style:family="paragraph" style:parent-style-name="ParentIndent"><style:paragraph-properties style:auto-text-indent="TRUE"/></style:style>"#,
                r#"<style:style style:name="S10" style:family="paragraph" style:parent-style-name="ParentAuto"><style:paragraph-properties fo:text-indent="0.5cm"/></style:style>"#,
                r#"<style:style style:name="S11" style:family="paragraph" style:parent-style-name="ParentMargin"><style:paragraph-properties fo:margin="0.5cm"/></style:style>"#,
                r#"<style:style style:name="S12" style:family="paragraph"><style:paragraph-properties loext:margin-left="2cm"/></style:style>"#,
                r#"<style:style style:name="S13" style:family="paragraph"><style:paragraph-properties loext:margin-left="2ic"/><style:text-properties fo:font-size="8pt" style:font-size-asian="20pt"/></style:style>"#,
                r#"<style:style style:name="S14" style:family="paragraph"><style:paragraph-properties loext:text-indent="1ic" fo:text-indent="1cm"/></style:style>"#,
            ),
            concat!(
                r#"<text:p text:style-name="S0">0</text:p><text:p text:style-name="S1">1</text:p>"#,
                r#"<text:p text:style-name="S2">2</text:p><text:p text:style-name="S3">3</text:p>"#,
                r#"<text:p text:style-name="S4">4</text:p><text:p text:style-name="S5">5</text:p>"#,
                r#"<text:p text:style-name="S6">6</text:p><text:p text:style-name="S7">7</text:p>"#,
                r#"<text:p text:style-name="S8">8</text:p><text:p text:style-name="S9">9</text:p>"#,
                r#"<text:p text:style-name="S10">10</text:p><text:p text:style-name="S11">11</text:p>"#,
                r#"<text:p text:style-name="S12">12</text:p><text:p text:style-name="S13">13</text:p>"#,
                r#"<text:p text:style-name="S14">14</text:p>"#,
                r#"<text:list><text:list-header><text:p text:style-name="S0">15</text:p></text:list-header></text:list>"#,
                r#"<text:numbered-paragraph><text:p text:style-name="S0">16</text:p></text:numbered-paragraph>"#,
            ),
        );
        let nodes = &projection.nodes;
        let check = |index: usize,
                     pick: fn(&EffectiveIndents) -> &EffectiveIndent,
                     centipoints: i64,
                     attribute: &str,
                     level: usize| {
            let indent = pick(indents_of(&nodes[index]));
            let source = indent
                .source
                .as_ref()
                .unwrap_or_else(|| panic!("node {index} has no source: {indent:?}"));
            assert_eq!(
                (indent.centipoints, source.attribute.as_str(), source.level),
                (
                    Some(centipoints),
                    format!("style:paragraph-properties/{attribute}").as_str(),
                    level
                ),
                "node {index}"
            );
        };
        // The shorthand alone sets both side margins.
        check(0, left, 2835, "fo:margin", 0);
        check(0, right, 2835, "fo:margin", 0);
        // A specific fo: attribute wins over the shorthand in either order;
        // the shorthand still sets the other side.
        check(1, left, 5669, "fo:margin-left", 0);
        check(1, right, 2835, "fo:margin", 0);
        // The shorthand wins over loext: in either order.
        check(2, left, 2835, "fo:margin", 0);
        check(3, left, 2835, "fo:margin", 0);
        // A rejected fo: value leaves the shorthand, or loext:, in charge.
        check(4, left, 2835, "fo:margin", 0);
        check(5, left, 1200, "loext:margin-left", 0);
        // With a specific fo: value, the later of fo: and loext: wins.
        check(6, left, 1200, "loext:margin-left", 0);
        // Rejected fo: indents and an auto-text-indent that is not a boolean
        // are ignored, so the parent's value counts.
        check(7, left, 2835, "fo:margin-left", 1);
        check(8, first_line, 2835, "fo:text-indent", 1);
        check(9, first_line, 2835, "fo:text-indent", 1);
        // A child's own first-line indent does not inherit auto-text-indent.
        check(10, first_line, 1417, "fo:text-indent", 0);
        // The shorthand is a declaration at its own level.
        check(11, left, 1417, "fo:margin", 0);
        // loext: takes absolute units too, and ic is the asian size.
        check(12, left, 5669, "loext:margin-left", 0);
        check(13, left, 4000, "loext:margin-left", 0);
        // The later of fo: and loext: wins for the first-line indent too.
        check(14, first_line, 2835, "fo:text-indent", 0);
        for index in [15, 16] {
            assert_eq!(
                unresolved_reason(&indents_of(&nodes[index]).margin_left),
                Some("NUMBERING_MAY_APPLY"),
                "node {index}"
            );
        }
    }

    /// **Same-part, same-key duplicates: the later definition in document
    /// order wins**; and on such input `autoContentStyles` counts
    /// **distinct keys**, not `style:style` elements.
    ///
    /// This pins both the win rule and the counting semantics. Neither had
    /// any test coverage on inputs with duplicate keys before this, since
    /// the repo's fixtures never contained one.
    #[test]
    fn duplicate_key_same_part_last_in_document_order_wins_and_counts_distinct_keys() {
        let styles = k2_styles("<office:styles/><office:automatic-styles/>");
        let content = k2_content(
            r#"
 <office:automatic-styles>
  <style:style style:name="P1" style:family="paragraph">
   <style:paragraph-properties fo:text-align="start"/>
  </style:style>
  <style:style style:name="P1" style:family="paragraph">
   <style:paragraph-properties fo:text-align="end"/>
  </style:style>
 </office:automatic-styles>
 <office:body><office:text><text:p text:style-name="P1">x</text:p></office:text></office:body>"#,
        );
        let projection =
            project_text_document(content.as_bytes(), styles.as_bytes(), &control()).unwrap();
        assert_eq!(
            k2_text_align(&projection),
            vec!["end"],
            "same-part, same-key duplicates: the **later** one in document order wins; getting `start` means it's first-wins instead"
        );
        assert_eq!(
            projection.stats.auto_content_styles, 1,
            "this counts distinct (family, name) keys, not style:style elements. \
             Two elements, one key => 1"
        );
    }

    /// The **universal negative** half of the counting contract: duplicate
    /// definitions are not reported by *any* other field, not just left out
    /// of the count.
    ///
    /// The duplicate-key test above only asserts
    /// `stats.autoContentStyles == 1`; it says nothing about whether some
    /// *other* field leaks the fact that a duplicate existed.
    ///
    /// The way to pin this: a document with a duplicate key and its
    /// **deduplicated twin** (keeping only the winning definition) must
    /// project to identical output in every field. Any future field that
    /// leaks the existence of the duplicate makes this fail — this checks
    /// "no other field", not some specific named field.
    ///
    /// **Scope, stated plainly**: this compares every field of the
    /// `Projection` type. Boundary fields outside the projection itself
    /// (properties of the input, such as `source.*`) are out of scope —
    /// those are expected to differ because the inputs differ.
    #[test]
    fn duplicate_definitions_are_not_reported_by_any_other_field() {
        let styles = k2_styles("<office:styles/><office:automatic-styles/>");
        let duplicated = k2_content(
            r#"
 <office:automatic-styles>
  <style:style style:name="P1" style:family="paragraph">
   <style:paragraph-properties fo:text-align="start"/>
  </style:style>
  <style:style style:name="P1" style:family="paragraph">
   <style:paragraph-properties fo:text-align="end"/>
  </style:style>
 </office:automatic-styles>
 <office:body><office:text><text:p text:style-name="P1">x</text:p></office:text></office:body>"#,
        );
        // Deduplicated twin: keep only the **winning** definition (the later one in document order).
        let deduplicated = k2_content(
            r#"
 <office:automatic-styles>
  <style:style style:name="P1" style:family="paragraph">
   <style:paragraph-properties fo:text-align="end"/>
  </style:style>
 </office:automatic-styles>
 <office:body><office:text><text:p text:style-name="P1">x</text:p></office:text></office:body>"#,
        );
        let with_duplicate =
            project_text_document(duplicated.as_bytes(), styles.as_bytes(), &control()).unwrap();
        let without =
            project_text_document(deduplicated.as_bytes(), styles.as_bytes(), &control()).unwrap();
        assert_eq!(
            format!("{with_duplicate:#?}"),
            format!("{without:#?}"),
            "the existence of the duplicate definition leaked into some field of the projection \
             — 'not reported by any other field' is a requirement, not just a description"
        );
    }

    /// **Cross-part `common` duplicates: the `content.xml` side wins.**
    ///
    /// Ingestion order is `styles.xml` first, then `content.xml`, so the
    /// latter overrides. `office:styles` inside `content.xml` is
    /// non-conformant input — this test only buys determinism and a change
    /// signal, not an endorsement that the input is valid.
    #[test]
    fn duplicate_common_key_across_parts_content_side_wins() {
        let styles = k2_styles(
            r#"
 <office:styles>
  <style:style style:name="Body" style:family="paragraph">
   <style:paragraph-properties fo:text-align="start"/>
  </style:style>
 </office:styles>
 <office:automatic-styles/>"#,
        );
        let content = k2_content(
            r#"
 <office:automatic-styles/>
 <office:styles>
  <style:style style:name="Body" style:family="paragraph">
   <style:paragraph-properties fo:text-align="justify"/>
  </style:style>
 </office:styles>
 <office:body><office:text><text:p text:style-name="Body">x</text:p></office:text></office:body>"#,
        );
        let projection =
            project_text_document(content.as_bytes(), styles.as_bytes(), &control()).unwrap();
        assert_eq!(
            k2_text_align(&projection),
            vec!["justify"],
            "ingestion order is styles.xml then content.xml, so content.xml wins"
        );
        assert_eq!(
            projection.stats.common_styles, 1,
            "the same key across parts is still one key"
        );
    }

    /// **Cross-bucket lookup order: `auto_content` before `common`.**
    #[test]
    fn bucket_lookup_order_prefers_automatic_over_common() {
        let styles = k2_styles(
            r#"
 <office:styles>
  <style:style style:name="Body" style:family="paragraph">
   <style:paragraph-properties fo:text-align="start"/>
  </style:style>
 </office:styles>
 <office:automatic-styles/>"#,
        );
        let content = k2_content(
            r#"
 <office:automatic-styles>
  <style:style style:name="Body" style:family="paragraph">
   <style:paragraph-properties fo:text-align="center"/>
  </style:style>
 </office:automatic-styles>
 <office:body><office:text><text:p text:style-name="Body">x</text:p></office:text></office:body>"#,
        );
        let projection =
            project_text_document(content.as_bytes(), styles.as_bytes(), &control()).unwrap();
        assert_eq!(
            k2_text_align(&projection),
            vec!["center"],
            "named lookup checks auto_content before common; getting `start` means the order is reversed"
        );
    }

    /// Every [`NodeSpec`] row has **only a primary reference** in this version.
    ///
    /// A non-empty `secondary` would mean a node has multiple style
    /// references, which raises three unanswered questions: which reference
    /// wins for the same `propertyKey`, how `computedProperties[]` would
    /// express which reference a value came from, and how the existing
    /// `project` response shape would need to change. Lifting this
    /// constraint requires answering those first.
    #[test]
    fn every_node_spec_row_has_only_a_primary_reference() {
        for spec in NODE_SPECS {
            assert!(
                spec.secondary.is_empty(),
                "kind `{}` has {} secondary references; this version requires it to always be empty",
                spec.kind,
                spec.secondary.len()
            );
            assert_eq!(spec.primary.role, "primary");
            assert_eq!(spec.refs().count(), 1);
        }
    }

    /// Gives a concrete, triggerable test to the invariant that
    /// **an automatic style's scope is the part it lives in**.
    ///
    /// Cross-part use of an automatic style is structurally impossible and
    /// is therefore not implemented as a runtime check — adding a check that
    /// can never fire would just be a code path with no fixture ever
    /// exercising it. But "structurally impossible" itself was previously
    /// backed by nothing but a one-line comment in `collect_styles()`.
    ///
    /// This test makes it triggerable: put an automatic style in
    /// `styles.xml`'s `office:automatic-styles` with the same name as one in
    /// `content.xml`, and assert that a content node's chain resolution does
    /// **not** pick it up.
    #[test]
    fn automatic_style_in_styles_xml_does_not_participate_in_content_chain_resolution() {
        const NS: &str = concat!(
            r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
            r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
            r#" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#,
            r#" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0""#,
        );

        let styles = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-styles{NS}>
 <office:styles/>
 <office:automatic-styles>
  <style:style style:name="P1" style:family="paragraph">
   <style:paragraph-properties fo:text-align="center"/>
  </style:style>
 </office:automatic-styles>
</office:document-styles>"#
        );

        // Scenario A: content.xml also defines P1 itself. Resolution must pick the content.xml one.
        let with_own = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content{NS}>
 <office:automatic-styles>
  <style:style style:name="P1" style:family="paragraph">
   <style:paragraph-properties fo:text-align="start"/>
  </style:style>
 </office:automatic-styles>
 <office:body><office:text><text:p text:style-name="P1">x</text:p></office:text></office:body>
</office:document-content>"#
        );
        let projection =
            project_text_document(with_own.as_bytes(), styles.as_bytes(), &control()).unwrap();
        let node = &projection.nodes[0];
        let aligns: Vec<&str> = node
            .computed_properties
            .iter()
            .filter(|property| property.property_key.ends_with(":text-align"))
            .map(|property| property.value.as_str())
            .collect();
        assert_eq!(
            aligns,
            vec!["start"],
            "must resolve to content.xml's P1; getting `center` means the styles.xml \
             automatic style leaked into scope"
        );

        // Scenario B: content.xml has **no** P1. The same-named one in
        // styles.xml must not be used — the reference should stay
        // unresolved rather than silently borrowing another part's definition.
        let without_own = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content{NS}>
 <office:automatic-styles/>
 <office:body><office:text><text:p text:style-name="P1">x</text:p></office:text></office:body>
</office:document-content>"#
        );
        let projection =
            project_text_document(without_own.as_bytes(), styles.as_bytes(), &control()).unwrap();
        assert!(
            projection.nodes[0].computed_properties.is_empty(),
            "content's chain resolution must not pick up styles.xml's automatic style"
        );
        assert_eq!(
            projection.stats.unresolved_style_refs,
            vec!["P1".to_owned()],
            "must be honestly reported as unresolved, not silently skipped"
        );
    }

    /// An unclassified style reference fails the whole projection closed,
    /// and the diagnostic **names which triple** triggered it.
    ///
    /// A code that doesn't say which triple only does half the job of
    /// letting the document say "there's a reference you don't handle" — the
    /// caller knows something's wrong but not what. Losing that locator is
    /// the same information gap that has bitten this codebase more than once.
    #[test]
    fn unclassified_style_reference_fails_closed_and_names_the_triple() {
        let error = try_project("PROJECTION-UNCLASSIFIED-REF.odt")
            .expect_err("an unclassified style reference must reject the whole projection");
        let diagnostic = error.diagnostic();
        assert_eq!(diagnostic.code, "PROJECTION_UNCLASSIFIED_STYLE_REFERENCE");
        assert_eq!(diagnostic.part.as_deref(), Some("content.xml"));
        assert_eq!(
            diagnostic.detail.as_deref(),
            Some("draw:rect@{urn:x-odf-rs:test:unclassified:1.0}style-ref"),
            "the cause must name the (element, attribute) that triggered the rejection"
        );

        // The same fixture passes if that triple is added to the
        // classification table — confirming the rejection's cause **is**
        // the classification table, not some other construct in the document.
        //
        // **The carrier is a synthetic attribute in a foreign namespace, not
        // a real ODF carrier.** A real ODF attribute can't be relied on to
        // stay unclassified forever, since the classification table is
        // meant to grow to cover every real triple whose value could
        // plausibly be a style name — but a foreign-namespace attribute can.
        assert!(
            classify_reference(
                CONTENT,
                (DRAW_NAMESPACE, "rect"),
                ("urn:x-odf-rs:test:unclassified:1.0", "style-ref"),
            )
            .is_none(),
            "this test assumes this triple is unclassified; if it's ever classified, switch to a different unclassified one"
        );
    }

    /// The classification table's `node-ref` class **matches** `NODE_SPECS`'s
    /// refs **exactly**.
    ///
    /// Both tables can be edited independently, so this assertion is what
    /// keeps them from diverging: add a kind without listing its reference
    /// attribute as `node-ref`, and the scan treats that attribute as
    /// "unclassified" and rejects the whole projection; get it backwards and
    /// the classification table claims the projection reads an attribute it
    /// doesn't actually read.
    #[test]
    fn node_ref_class_matches_node_specs_exactly() {
        let mut from_table: Vec<(&str, &str, &str, &str)> = STYLE_REFERENCE_SOURCES
            .iter()
            .filter(|source| source.class == RefClass::NodeRef)
            .map(|source| {
                (
                    source.element.0,
                    source.element.1,
                    source.attribute.0,
                    source.attribute.1,
                )
            })
            .collect();
        let mut from_specs: Vec<(&str, &str, &str, &str)> = NODE_SPECS
            .iter()
            .flat_map(|spec| {
                spec.refs().map(|style_ref| {
                    (
                        spec.element.0,
                        spec.element.1,
                        style_ref.attr.0,
                        style_ref.attr.1,
                    )
                })
            })
            .collect();
        from_table.sort_unstable();
        from_specs.sort_unstable();
        assert_eq!(
            from_table, from_specs,
            "the classification table's node-ref class doesn't match NODE_SPECS's refs"
        );

        // `node-ref` rows are always in content.xml (that's the part scope for automatic styles).
        for source in STYLE_REFERENCE_SOURCES {
            if source.class == RefClass::NodeRef {
                assert_eq!(
                    source.part, CONTENT,
                    "node-ref only ever applies to content.xml"
                );
            }
        }
    }

    /// `list_valued()` is **exactly** the set of attributes typed
    /// `styleNameRefs` in the pinned schemas — each of the three schema
    /// versions (1.2/1.3/1.4) is parsed dynamically.
    ///
    /// This test pins staying in sync with the pinned schema, not the shape
    /// of the key (in all three schemas, `styleNameRefs` corresponds exactly
    /// to local name ∈ {`class-names`, `stroke-dash-names`}, so keying on
    /// local name alone or on `(namespace, local)` are extensionally
    /// identical here and no mutation could tell them apart — `(namespace,
    /// local)` is used only to match the shape of the rest of the table).
    ///
    /// Parsed the same way as the analogous dynamically-enumerated version
    /// assertion elsewhere in the crate: through `SchemaCatalog`'s
    /// **SHA-256-verified** assets, not by reading the file directly.
    #[test]
    fn list_valued_matches_pinned_schema_style_name_refs_attributes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let catalog = SchemaCatalog::load_from_repository_root(&root).unwrap();

        let mut versions = 0usize;
        for version in OdfVersion::ALL.iter().copied() {
            let (_, text) = catalog
                .read_verified_asset(version, SchemaRole::Document)
                .unwrap();
            versions += 1;

            // The RelaxNG grammar is itself XML; parse it with xot and find
            // every `<attribute name="prefix:local">` whose content is
            // `<ref name="styleNameRefs"/>`.
            let mut xot = Xot::new();
            let document = xot.parse(&text).unwrap();
            let prefixes = schema_prefix_bindings(&text);

            let mut from_schema: BTreeSet<(String, String)> = BTreeSet::new();
            for node in xot.descendants(document) {
                let Some((namespace, local)) = element_name(&xot, node) else {
                    continue;
                };
                if namespace != RELAXNG_NAMESPACE || local != "attribute" {
                    continue;
                }
                let Some(qualified) = xot
                    .attributes(node)
                    .iter()
                    .find(|(name, _)| xot.name_ns_str(*name) == ("name", ""))
                    .map(|(_, value)| value.to_owned())
                else {
                    continue;
                };
                let refers_to_list = xot.descendants(node).any(|child| {
                    element_name(&xot, child)
                        .is_some_and(|(ns, l)| ns == RELAXNG_NAMESPACE && l == "ref")
                        && xot.attributes(child).iter().any(|(name, value)| {
                            xot.name_ns_str(name) == ("name", "") && value == "styleNameRefs"
                        })
                });
                if !refers_to_list {
                    continue;
                }
                let (prefix, attribute_local) = qualified
                    .split_once(':')
                    .expect("every attribute name in the ODF schema has a prefix");
                let namespace = prefixes
                    .get(prefix)
                    .unwrap_or_else(|| panic!("schema does not declare prefix `{prefix}`"));
                from_schema.insert((namespace.clone(), attribute_local.to_owned()));
            }

            // Positive control: if parsing found 0, this test is vacuous.
            assert!(
                !from_schema.is_empty(),
                "parsed 0 styleNameRefs attributes out of the ODF schema — parsing is broken"
            );
            // Anti-triviality: each schema has exactly these four (1.1 included too).
            // Parsing one fewer would also fail here, otherwise "parsing is
            // broken but one is still left" would pass.
            assert_eq!(
                from_schema.len(),
                4,
                "the pinned schema should have 4 styleNameRefs attributes, got {from_schema:?}"
            );

            let from_code: BTreeSet<(String, String)> = from_schema
                .iter()
                .filter(|(namespace, local)| list_valued((namespace.as_str(), local.as_str())))
                .cloned()
                .collect();
            assert_eq!(
                from_code, from_schema,
                "some styleNameRefs attribute was not recognized by list_valued()"
            );
        }
        assert_eq!(
            versions,
            OdfVersion::ALL.len(),
            "every pinned document schema must be exercised ({} versions)",
            OdfVersion::ALL.len()
        );

        // Reverse direction: the attributes `list_valued()` calls true are
        // **exactly** those four, no more, no less. Quantified over the
        // full `STYLE_REFERENCE_SOURCES` table.
        let list_rows: BTreeSet<(&str, &str)> = STYLE_REFERENCE_SOURCES
            .iter()
            .filter(|source| list_valued(source.attribute))
            .map(|source| source.attribute)
            .collect();
        assert_eq!(
            list_rows,
            BTreeSet::from([(TEXT_NAMESPACE, "class-names")]),
            "the intersection of the classification table and the pinned schema's styleNameRefs must be exactly text:class-names"
        );
        assert!(list_valued((DRAW_NAMESPACE, "stroke-dash-names")));
        assert!(list_valued((DRAW_NAMESPACE, "class-names")));
        assert!(list_valued((PRESENTATION_NAMESPACE, "class-names")));
        // Single-valued position: `styleNameRef` (a single NCName or empty) must **not** be judged a list.
        assert!(!list_valued((TEXT_NAMESPACE, "style-name")));
        assert!(!list_valued((STYLE_NAMESPACE, "parent-style-name")));
        // loext extension attributes have no OASIS type: they take the whole value, by explicit ruling.
        assert!(!list_valued((LOEXT_NAMESPACE, "marker-style-name")));
    }

    const RELAXNG_NAMESPACE: &str = "http://relaxng.org/ns/structure/1.0";

    /// Extract `xmlns:prefix="..."` bindings from the raw RelaxNG grammar text.
    ///
    /// Shaped the same as the equivalent parsing in `foreign_content.rs`
    /// (all three ODF schemas declare every prefix on the root element; 1.2's
    /// `<attribute>` has no `rng:` prefix, so element comparison goes by
    /// namespace rather than prefix).
    fn schema_prefix_bindings(text: &str) -> BTreeMap<String, String> {
        let mut declared = BTreeMap::new();
        let mut rest = text;
        while let Some(index) = rest.find("xmlns:") {
            rest = &rest[index + "xmlns:".len()..];
            let Some(equals) = rest.find("=\"") else {
                break;
            };
            let prefix = rest[..equals].to_owned();
            let tail = &rest[equals + 2..];
            let Some(end) = tail.find('"') else { break };
            declared.insert(prefix, tail[..end].to_owned());
            rest = &tail[end..];
        }
        declared
    }

    /// The family-referenceability lookup covers all 94 rows of the
    /// content-side gate domain. Nine determinate rows match `NODE_SPECS`
    /// and two are the table-cell default inheritance sources.
    ///
    /// This also pins the gate domain's distribution — **11 determinate / 83
    /// unannotated** — as a regression fact: if the classification table
    /// grows or `NODE_SPECS` changes a family, these numbers stop matching
    /// and this fails.
    ///
    /// Note the direction of change so far: growing the classification table
    /// only ever adds `KnownUnread` rows with no family annotation, so it
    /// makes the gate **stricter** (more counted as "could reference any
    /// family", never fewer). The one exception was flipping the
    /// content-side `table:table-row`/`table:table-column` rows from
    /// `KnownUnread` to `NodeRef`, which left the table size and gate domain
    /// unchanged but moved two rows from "unannotated" to "determinate" (6 →
    /// 8), shrinking the gate's fail-closed surface instead of growing it.
    /// **This is not proof that the other rows can never reference
    /// `paragraph`** — that would require ODF semantic interpretation this
    /// repo has no way to derive; it's just a lookup gap that's covered by
    /// failing closed.
    #[test]
    fn family_referenceability_covers_gate_domain_and_matches_node_specs() {
        let gate_domain: Vec<&RefSource> = STYLE_REFERENCE_SOURCES
            .iter()
            .filter(|source| {
                source.part == CONTENT
                    && matches!(
                        source.class,
                        RefClass::NodeRef
                            | RefClass::InheritedCell
                            | RefClass::Chain
                            | RefClass::KnownUnread
                    )
            })
            .collect();
        assert_eq!(gate_domain.len(), 94, "the gate domain should have 94 rows");

        let mut determinate = 0usize;
        let mut fail_closed = 0usize;
        for source in &gate_domain {
            match referenceable_families(source.element, source.attribute) {
                Some(families) => {
                    determinate += 1;
                    match source.class {
                        RefClass::NodeRef => {
                            let spec = node_spec(source.element.0, source.element.1)
                                .expect("a node-ref class element must be in NODE_SPECS");
                            let expected: Vec<&str> = spec
                                .refs()
                                .filter(|style_ref| style_ref.attr == source.attribute)
                                .map(|style_ref| style_ref.family)
                                .collect();
                            assert_eq!(families, expected.as_slice());
                        }
                        RefClass::InheritedCell => {
                            assert_eq!(families, ["table-cell"].as_slice());
                        }
                        _ => panic!(
                            "an unread or indeterminate class acquired a family: {:?}",
                            (source.element, source.attribute)
                        ),
                    }
                }
                None => {
                    fail_closed += 1;
                    assert!(
                        matches!(source.class, RefClass::Chain | RefClass::KnownUnread),
                        "the node-ref class must not lack a family annotation: {:?}",
                        (source.element, source.attribute)
                    );
                }
            }
        }
        assert_eq!(determinate, 11, "11 rows should have a determinate family");
        assert_eq!(fail_closed, 83, "83 rows should have no family annotation");

        // The eleven determinate positions, one by one.
        for (element, attribute, family) in [
            (
                (TEXT_NAMESPACE, "p"),
                (TEXT_NAMESPACE, "style-name"),
                "paragraph",
            ),
            (
                (TEXT_NAMESPACE, "h"),
                (TEXT_NAMESPACE, "style-name"),
                "paragraph",
            ),
            (
                (TEXT_NAMESPACE, "span"),
                (TEXT_NAMESPACE, "style-name"),
                "text",
            ),
            (
                (TABLE_NAMESPACE, "table"),
                (TABLE_NAMESPACE, "style-name"),
                "table",
            ),
            (
                (TABLE_NAMESPACE, "table-cell"),
                (TABLE_NAMESPACE, "style-name"),
                "table-cell",
            ),
            (
                (TABLE_NAMESPACE, "covered-table-cell"),
                (TABLE_NAMESPACE, "style-name"),
                "table-cell",
            ),
            (
                (TABLE_NAMESPACE, "table-row"),
                (TABLE_NAMESPACE, "style-name"),
                "table-row",
            ),
            (
                (TABLE_NAMESPACE, "table-column"),
                (TABLE_NAMESPACE, "style-name"),
                "table-column",
            ),
            (
                (TABLE_NAMESPACE, "table-row"),
                (TABLE_NAMESPACE, "default-cell-style-name"),
                "table-cell",
            ),
            (
                (TABLE_NAMESPACE, "table-column"),
                (TABLE_NAMESPACE, "default-cell-style-name"),
                "table-cell",
            ),
            (
                (DRAW_NAMESPACE, "frame"),
                (DRAW_NAMESPACE, "style-name"),
                "graphic",
            ),
        ] {
            assert_eq!(
                referenceable_families(element, attribute),
                Some([family].as_slice()),
                "{element:?} {attribute:?}"
            );
            assert!(position_may_reference_family(element, attribute, family));
            assert!(
                !position_may_reference_family(element, attribute, "no-such-family"),
                "a determinate position must not return true for an arbitrary family"
            );
        }

        // Direction of the fail-closed default: an unannotated position returns true for **any** family.
        assert!(position_may_reference_family(
            (TEXT_NAMESPACE, "p"),
            (LOEXT_NAMESPACE, "marker-style-name"),
            "paragraph"
        ));
        assert!(position_may_reference_family(
            (TEXT_NAMESPACE, "p"),
            (LOEXT_NAMESPACE, "marker-style-name"),
            "text"
        ));

        // `draw:frame`'s two attributes belong to different classes and must not cross-contaminate.
        assert_eq!(
            referenceable_families((DRAW_NAMESPACE, "frame"), (DRAW_NAMESPACE, "style-name")),
            Some(["graphic"].as_slice())
        );
        assert_eq!(
            referenceable_families(
                (DRAW_NAMESPACE, "frame"),
                (DRAW_NAMESPACE, "text-style-name")
            ),
            None,
            "draw:frame@draw:text-style-name is an inheritance chain with no node-family annotation"
        );
    }

    /// How well `gate_positions()` filters node-ref positions for two fenced families.
    ///
    /// `paragraph` excludes seven node-ref positions: `text:span`,
    /// `table:table`, `table:table-cell`, `table:covered-table-cell`, `table:table-row`,
    /// `table:table-column`, and `draw:frame`; `text` excludes `text:p`,
    /// `text:h`, and those same five others.
    ///
    /// **The excluded count only changes when the node-ref class itself
    /// changes.** Purely adding rows to the classification table doesn't
    /// move it, since new rows are always `KnownUnread` with no family
    /// annotation (their elements aren't in `NODE_SPECS`) — that only moves
    /// `all`. Flipping `table:table-row`/`table:table-column` from
    /// `KnownUnread` to `NodeRef` is the one case that changed the excluded
    /// count itself, from 4/5 to 6/7.
    #[test]
    fn gate_positions_filters_node_ref_positions_by_family() {
        let all = 92usize;
        let paragraph = gate_positions("paragraph");
        let text = gate_positions("text");
        assert_eq!(
            paragraph.len(),
            all - 7,
            "paragraph should exclude 7 node-ref positions"
        );
        assert_eq!(
            text.len(),
            all - 8,
            "text should exclude 8 node-ref positions"
        );

        let span = (
            (TEXT_NAMESPACE, "span"),
            (TEXT_NAMESPACE, "style-name"),
            false,
        );
        assert!(
            !paragraph.contains(&span),
            "span cannot reference paragraph"
        );
        assert!(text.contains(&span));

        let cell = (
            (TABLE_NAMESPACE, "table-cell"),
            (TABLE_NAMESPACE, "style-name"),
            false,
        );
        assert!(
            !paragraph.contains(&cell),
            "table-cell cannot reference paragraph"
        );
        assert!(!text.contains(&cell));

        let covered = (
            (TABLE_NAMESPACE, "covered-table-cell"),
            (TABLE_NAMESPACE, "style-name"),
            false,
        );
        assert!(!paragraph.contains(&covered));
        assert!(!text.contains(&covered));
        assert!(gate_positions("table-cell").contains(&covered));

        // List-valued arm: `text:class-names` stays in both families
        // (KnownUnread, fail-closed), and its value shape is a list.
        for family in ["paragraph", "text"] {
            let positions = gate_positions(family);
            let class_names: Vec<_> = positions
                .iter()
                .filter(|(_, attribute, _)| *attribute == (TEXT_NAMESPACE, "class-names"))
                .collect();
            assert_eq!(
                class_names.len(),
                3,
                "the content side has 3 class-names rows"
            );
            assert!(
                class_names.iter().all(|(_, _, is_list)| *is_list),
                "class-names must be a list-valued arm"
            );
        }

        // `NotAReference` never enters the gate domain (this is what keeps the gate precise).
        assert!(
            !paragraph.iter().any(
                |(element, attribute, _)| *element == (TABLE_NAMESPACE, "table")
                    && *attribute == (TABLE_NAMESPACE, "name")
            ),
            "table:table@table:name is NotAReference and must not enter the gate domain"
        );
    }

    /// The classification table itself has no duplicate triples.
    ///
    /// A duplicate row would make `classify_reference()`'s linear lookup
    /// silently take the first match; if the two rows disagreed on
    /// classification, it would become "looks classified, but which row
    /// actually applies is unclear".
    #[test]
    fn reference_source_table_has_no_duplicate_triples() {
        let mut triples: Vec<_> = STYLE_REFERENCE_SOURCES
            .iter()
            .map(|source| (source.part, source.element, source.attribute))
            .collect();
        let count = triples.len();
        triples.sort_unstable();
        triples.dedup();
        assert_eq!(
            triples.len(),
            count,
            "STYLE_REFERENCE_SOURCES has duplicate triples"
        );
        assert_eq!(count, 258, "the table should have 258 triples");
    }

    /// The classification table is **closed** under swapping `part`.
    ///
    /// For every row `(part, element, attribute)` in the table, `(the other
    /// part, element, attribute)` must also be in the table. The
    /// quantification domain is `STYLE_REFERENCE_SOURCES` itself — membership
    /// can only change by editing that constant, so this criterion is a
    /// tool-closed enumeration, not a hand-maintained mirror.
    ///
    /// **This replaces manually checking each row for a missing twin**,
    /// which is exactly the kind of gap this table has had before: under
    /// this test, adding a row for only one part fails immediately.
    #[test]
    fn reference_source_table_is_closed_under_part_swap() {
        // (part, element, attribute) triple identifying a reference source row.
        type ReferenceTriple = (
            &'static str,
            (&'static str, &'static str),
            (&'static str, &'static str),
        );
        let triples: BTreeSet<ReferenceTriple> = STYLE_REFERENCE_SOURCES
            .iter()
            .map(|source| (source.part, source.element, source.attribute))
            .collect();
        let missing: Vec<_> = triples
            .iter()
            .map(|(part, element, attribute)| {
                let other = if *part == CONTENT { STYLES } else { CONTENT };
                (other, *element, *attribute)
            })
            .filter(|twin| !triples.contains(twin))
            .collect();
        assert!(
            missing.is_empty(),
            "the classification table is not closed under part swap, missing these twin rows: {missing:?}"
        );
    }

    /// A twin row's class is determined by a **total function** from the
    /// content-side class to the styles-side class:
    ///
    /// | content side | styles side |
    /// | --- | --- |
    /// | `NodeRef` | `KnownUnread` |
    /// | `InheritedCell` | `KnownUnread` |
    /// | `KnownUnread` | `KnownUnread` |
    /// | `NotAReference` | `NotAReference` |
    /// | `Chain` | `Chain` |
    ///
    /// The rationale for the first row: the projection only walks nodes in
    /// the `content.xml` tree (pinned by the tail of
    /// `node_ref_class_matches_node_specs_exactly`), so the same carrier on
    /// the `styles.xml` side **is** a style reference but **isn't read** by
    /// the projection — which is exactly the definition of `KnownUnread`.
    ///
    /// **This is deliberately not "the two sides are equal, except for the
    /// following special cases"**: an "equal" arm would also let
    /// `(NodeRef, NodeRef)` through, which is exactly the shape the previous
    /// paragraph forbids.
    #[test]
    fn twin_row_class_follows_a_total_function() {
        // (part, element, attribute) triple identifying a reference source row.
        type ReferenceTriple = (
            &'static str,
            (&'static str, &'static str),
            (&'static str, &'static str),
        );
        let by_triple: BTreeMap<ReferenceTriple, RefClass> = STYLE_REFERENCE_SOURCES
            .iter()
            .map(|source| {
                (
                    (source.part, source.element, source.attribute),
                    source.class,
                )
            })
            .collect();
        // Written as **a mapping from the content-side class to the
        // styles-side class**, not "the two sides are equal, or one of the
        // following special cases" — the latter's "equal" arm would also let
        // `(NodeRef, NodeRef)` through, which is exactly what this test is
        // meant to catch. The exhaustiveness of this `match` forces this
        // function to be updated whenever `RefClass` gains a variant.
        let expected_styles_side = |content: RefClass| match content {
            RefClass::NodeRef => RefClass::KnownUnread,
            RefClass::InheritedCell => RefClass::KnownUnread,
            RefClass::KnownUnread => RefClass::KnownUnread,
            RefClass::NotAReference => RefClass::NotAReference,
            RefClass::Chain => RefClass::Chain,
        };
        for ((part, element, attribute), class) in &by_triple {
            if *part != CONTENT {
                continue; // Judge each carrier once, from the content side.
            }
            let twin = *by_triple.get(&(STYLES, *element, *attribute)).expect(
                "closure is guaranteed by reference_source_table_is_closed_under_part_swap",
            );
            let expected = expected_styles_side(*class);
            assert_eq!(
                twin, expected,
                "{element:?}@{attribute:?}: content side is {class:?}, styles side should be {expected:?} but is {twin:?}"
            );
        }
    }

    /// The carrier set is a **frozen expectation**, and every carrier
    /// appears in exactly two parts.
    ///
    /// **This checks three things of different strength, kept separate**:
    ///
    /// 1. **An arithmetic identity**, `254 == 2 × 127` — derived from the
    ///    table itself, so an edit to only one side fails immediately.
    /// 2. **A frozen expectation of carrier identity** — the 127-row list
    ///    below is the exact carrier set as of the current table.
    /// 3. **A frozen expectation of the class column** — the same list also
    ///    carries the content-side and styles-side class for each carrier;
    ///    swapping two classes while keeping the row count the same would
    ///    pass layers 1 and 2 without this layer. This is a **regression
    ///    pin**, not a property derived from the table itself: the source of
    ///    truth is `STYLE_REFERENCE_SOURCES`, and this list is a mirror of
    ///    it — any divergence is the alarm. Anyone legitimately adding a
    ///    carrier must update both this list and `expected_carriers`'s
    ///    length, which is exactly what makes the change visible.
    ///
    /// **Why layer 2 is needed**: pinning only the cardinality (layer 1) was
    /// tested against a mutation that *swapped* one carrier for another
    /// (removing one carrier's two rows, adding a different carrier's two
    /// rows) while keeping the counts the same — the whole workspace's test
    /// suite still passed. **Nothing caught it.** Layer 2 closes that gap by
    /// naming the actual carriers, not just their count.
    ///
    /// **This test does not claim** "the carrier set is identical to what it
    /// was before the table grew" — that would be a claim about history that
    /// the running code has no way to check; it only claims the set matches
    /// what's listed here, now.
    #[test]
    fn carrier_set_matches_frozen_expectations_with_exactly_two_parts_each() {
        let expected_carriers: [(&str, &str, &str, &str, &str, &str); 129] = [
            (
                OFFICE_NAMESPACE,
                "annotation",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                DRAW_NAMESPACE,
                "caption",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                DRAW_NAMESPACE,
                "circle",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                TEXT_NAMESPACE,
                "a",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "a",
                TEXT_NAMESPACE,
                "visited-style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "bookmark",
                TEXT_NAMESPACE,
                "name",
                "NotAReference",
                "NotAReference",
            ),
            (
                DRAW_NAMESPACE,
                "connector",
                DRAW_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                DRAW_NAMESPACE,
                "connector",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                DRAW_NAMESPACE,
                "control",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                LOEXT_NAMESPACE,
                "covered-table-cell",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "covered-table-cell",
                TABLE_NAMESPACE,
                "style-name",
                "NodeRef",
                "KnownUnread",
            ),
            (
                DRAW_NAMESPACE,
                "custom-shape",
                DRAW_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                DRAW_NAMESPACE,
                "custom-shape",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                TEXT_NAMESPACE,
                "date",
                STYLE_NAMESPACE,
                "data-style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "default-style",
                STYLE_NAMESPACE,
                "family",
                "NotAReference",
                "NotAReference",
            ),
            (
                DRAW_NAMESPACE,
                "enhanced-geometry",
                DRAW_NAMESPACE,
                "enhanced-path",
                "NotAReference",
                "NotAReference",
            ),
            (
                DRAW_NAMESPACE,
                "frame",
                TEXT_NAMESPACE,
                "anchor-type",
                "NotAReference",
                "NotAReference",
            ),
            (
                DRAW_NAMESPACE,
                "frame",
                DRAW_NAMESPACE,
                "style-name",
                "NodeRef",
                "KnownUnread",
            ),
            (
                DRAW_NAMESPACE,
                "frame",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                DRAW_NAMESPACE,
                "g",
                DRAW_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "graphic-properties",
                TEXT_NAMESPACE,
                "anchor-type",
                "NotAReference",
                "NotAReference",
            ),
            (
                STYLE_NAMESPACE,
                "graphic-properties",
                STYLE_NAMESPACE,
                "horizontal-rel",
                "NotAReference",
                "NotAReference",
            ),
            (
                STYLE_NAMESPACE,
                "graphic-properties",
                STYLE_NAMESPACE,
                "vertical-rel",
                "NotAReference",
                "NotAReference",
            ),
            (
                TEXT_NAMESPACE,
                "h",
                TEXT_NAMESPACE,
                "class-names",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "h",
                LOEXT_NAMESPACE,
                "marker-style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "h",
                TEXT_NAMESPACE,
                "style-name",
                "NodeRef",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "illustration-index",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "illustration-index-source",
                TEXT_NAMESPACE,
                "caption-sequence-name",
                "NotAReference",
                "NotAReference",
            ),
            (
                TEXT_NAMESPACE,
                "index-entry-link-start",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "index-source-style",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "index-title",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "index-title-template",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                DRAW_NAMESPACE,
                "line",
                DRAW_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                DRAW_NAMESPACE,
                "line",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                TEXT_NAMESPACE,
                "linenumbering-configuration",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "list",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "list-item",
                TEXT_NAMESPACE,
                "style-override",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "list-level-style-bullet",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "list-level-style-number",
                STYLE_NAMESPACE,
                "num-format",
                "NotAReference",
                "NotAReference",
            ),
            (
                TEXT_NAMESPACE,
                "list-level-style-number",
                STYLE_NAMESPACE,
                "num-list-format-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "list-level-style-number",
                STYLE_NAMESPACE,
                "num-prefix",
                "NotAReference",
                "NotAReference",
            ),
            (
                TEXT_NAMESPACE,
                "list-level-style-number",
                STYLE_NAMESPACE,
                "num-suffix",
                "NotAReference",
                "NotAReference",
            ),
            (
                TEXT_NAMESPACE,
                "list-level-style-number",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "list-style",
                STYLE_NAMESPACE,
                "display-name",
                "NotAReference",
                "NotAReference",
            ),
            (
                STYLE_NAMESPACE,
                "map",
                STYLE_NAMESPACE,
                "apply-style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "master-page",
                STYLE_NAMESPACE,
                "next-style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "master-page",
                STYLE_NAMESPACE,
                "page-layout-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "master-page",
                DRAW_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "notes-configuration",
                TEXT_NAMESPACE,
                "citation-body-style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "notes-configuration",
                TEXT_NAMESPACE,
                "citation-style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "notes-configuration",
                TEXT_NAMESPACE,
                "master-page-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "outline-level-style",
                STYLE_NAMESPACE,
                "num-list-format-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "outline-level-style",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "p",
                TEXT_NAMESPACE,
                "class-names",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "p",
                LOEXT_NAMESPACE,
                "marker-style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "p",
                TEXT_NAMESPACE,
                "style-name",
                "NodeRef",
                "KnownUnread",
            ),
            (
                DRAW_NAMESPACE,
                "polyline",
                DRAW_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                DRAW_NAMESPACE,
                "polyline",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                DRAW_NAMESPACE,
                "rect",
                DRAW_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                DRAW_NAMESPACE,
                "rect",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                TEXT_NAMESPACE,
                "section",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "sequence",
                TEXT_NAMESPACE,
                "name",
                "NotAReference",
                "NotAReference",
            ),
            (
                TEXT_NAMESPACE,
                "sequence-decl",
                TEXT_NAMESPACE,
                "name",
                "NotAReference",
                "NotAReference",
            ),
            (
                TEXT_NAMESPACE,
                "span",
                TEXT_NAMESPACE,
                "class-names",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "span",
                TEXT_NAMESPACE,
                "style-name",
                "NodeRef",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "style",
                STYLE_NAMESPACE,
                "display-name",
                "NotAReference",
                "NotAReference",
            ),
            (
                STYLE_NAMESPACE,
                "style",
                STYLE_NAMESPACE,
                "family",
                "NotAReference",
                "NotAReference",
            ),
            (
                STYLE_NAMESPACE,
                "style",
                LOEXT_NAMESPACE,
                "linked-style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "style",
                STYLE_NAMESPACE,
                "list-style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "style",
                STYLE_NAMESPACE,
                "master-page-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "style",
                STYLE_NAMESPACE,
                "next-style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "style",
                STYLE_NAMESPACE,
                "parent-style-name",
                "Chain",
                "Chain",
            ),
            (
                LOEXT_NAMESPACE,
                "table",
                TABLE_NAMESPACE,
                "name",
                "NotAReference",
                "NotAReference",
            ),
            (
                TABLE_NAMESPACE,
                "table",
                TABLE_NAMESPACE,
                "name",
                "NotAReference",
                "NotAReference",
            ),
            (
                LOEXT_NAMESPACE,
                "table",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "table",
                TABLE_NAMESPACE,
                "style-name",
                "NodeRef",
                "KnownUnread",
            ),
            (
                LOEXT_NAMESPACE,
                "table-cell",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "table-cell",
                TABLE_NAMESPACE,
                "style-name",
                "NodeRef",
                "KnownUnread",
            ),
            (
                LOEXT_NAMESPACE,
                "table-column",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "table-column",
                TABLE_NAMESPACE,
                "default-cell-style-name",
                "InheritedCell",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "table-column",
                TABLE_NAMESPACE,
                "style-name",
                "NodeRef",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "table-formula",
                STYLE_NAMESPACE,
                "data-style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "table-of-content",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TEXT_NAMESPACE,
                "table-of-content-entry-template",
                TEXT_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                LOEXT_NAMESPACE,
                "table-row",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "table-row",
                TABLE_NAMESPACE,
                "default-cell-style-name",
                "InheritedCell",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "table-row",
                TABLE_NAMESPACE,
                "style-name",
                "NodeRef",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "text-properties",
                FO_NAMESPACE,
                "font-style",
                "NotAReference",
                "NotAReference",
            ),
            (
                STYLE_NAMESPACE,
                "text-properties",
                STYLE_NAMESPACE,
                "font-style-asian",
                "NotAReference",
                "NotAReference",
            ),
            (
                STYLE_NAMESPACE,
                "text-properties",
                FO_NAMESPACE,
                "font-variant",
                "NotAReference",
                "NotAReference",
            ),
            (
                STYLE_NAMESPACE,
                "text-properties",
                FO_NAMESPACE,
                "font-weight",
                "NotAReference",
                "NotAReference",
            ),
            (
                STYLE_NAMESPACE,
                "text-properties",
                STYLE_NAMESPACE,
                "font-weight-asian",
                "NotAReference",
                "NotAReference",
            ),
            (
                DRAW_NAMESPACE,
                "ellipse",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                DRAW_NAMESPACE,
                "measure",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                DRAW_NAMESPACE,
                "path",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                DRAW_NAMESPACE,
                "polygon",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                DRAW_NAMESPACE,
                "regular-polygon",
                DRAW_NAMESPACE,
                "text-style-name",
                "Chain",
                "Chain",
            ),
            (
                DRAW_NAMESPACE,
                "frame",
                PRESENTATION_NAMESPACE,
                "style-name",
                "Chain",
                "Chain",
            ),
            (
                DRAW_NAMESPACE,
                "page",
                DRAW_NAMESPACE,
                "master-page-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                DRAW_NAMESPACE,
                "page-thumbnail",
                DRAW_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                DRAW_NAMESPACE,
                "page-thumbnail",
                PRESENTATION_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                DRAW_NAMESPACE,
                "page",
                DRAW_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                PRESENTATION_NAMESPACE,
                "date-time-decl",
                STYLE_NAMESPACE,
                "data-style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                PRESENTATION_NAMESPACE,
                "notes",
                DRAW_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                PRESENTATION_NAMESPACE,
                "notes",
                STYLE_NAMESPACE,
                "page-layout-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "graphic-properties",
                DRAW_NAMESPACE,
                "fill-gradient-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "handout-master",
                DRAW_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                STYLE_NAMESPACE,
                "handout-master",
                STYLE_NAMESPACE,
                "page-layout-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "body",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "even-columns",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "even-rows",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "first-column",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "first-row",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "last-column",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "last-row",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "odd-columns",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                TABLE_NAMESPACE,
                "odd-rows",
                TABLE_NAMESPACE,
                "style-name",
                "KnownUnread",
                "KnownUnread",
            ),
            (
                ANIM_NAMESPACE,
                "animate",
                ANIM_NAMESPACE,
                "sub-item",
                "NotAReference",
                "NotAReference",
            ),
            (
                ANIM_NAMESPACE,
                "set",
                ANIM_NAMESPACE,
                "sub-item",
                "NotAReference",
                "NotAReference",
            ),
            (
                ANIM_NAMESPACE,
                "transitionFilter",
                ANIM_NAMESPACE,
                "sub-item",
                "NotAReference",
                "NotAReference",
            ),
            (
                DRAW_NAMESPACE,
                "custom-shape",
                DRAW_NAMESPACE,
                "name",
                "NotAReference",
                "NotAReference",
            ),
            (
                DRAW_NAMESPACE,
                "frame",
                DRAW_NAMESPACE,
                "name",
                "NotAReference",
                "NotAReference",
            ),
            (
                DRAW_NAMESPACE,
                "frame",
                PRESENTATION_NAMESPACE,
                "class",
                "NotAReference",
                "NotAReference",
            ),
            (
                DRAW_NAMESPACE,
                "g",
                DRAW_NAMESPACE,
                "name",
                "NotAReference",
                "NotAReference",
            ),
            (
                DRAW_NAMESPACE,
                "gradient",
                DRAW_NAMESPACE,
                "display-name",
                "NotAReference",
                "NotAReference",
            ),
            (
                DRAW_NAMESPACE,
                "gradient",
                DRAW_NAMESPACE,
                "name",
                "NotAReference",
                "NotAReference",
            ),
            (
                PRESENTATION_NAMESPACE,
                "placeholder",
                PRESENTATION_NAMESPACE,
                "object",
                "NotAReference",
                "NotAReference",
            ),
            (
                STYLE_NAMESPACE,
                "graphic-properties",
                DRAW_NAMESPACE,
                "color-mode",
                "NotAReference",
                "NotAReference",
            ),
            (
                STYLE_NAMESPACE,
                "master-page",
                STYLE_NAMESPACE,
                "display-name",
                "NotAReference",
                "NotAReference",
            ),
        ];
        // (element, attribute) carrier identity.
        type Carrier = ((&'static str, &'static str), (&'static str, &'static str));
        let actual: BTreeSet<Carrier> = STYLE_REFERENCE_SOURCES
            .iter()
            .map(|source| (source.element, source.attribute))
            .collect();
        let frozen: BTreeSet<Carrier> = expected_carriers
            .iter()
            .map(|(ens, el, ans, at, _, _)| ((*ens, *el), (*ans, *at)))
            .collect();
        assert_eq!(
            frozen.len(),
            expected_carriers.len(),
            "the frozen list itself has duplicates"
        );
        let added: Vec<_> = actual.difference(&frozen).collect();
        let removed: Vec<_> = frozen.difference(&actual).collect();
        assert!(
            added.is_empty() && removed.is_empty(),
            "the carrier set has diverged from the frozen expectation — added {added:?} / removed {removed:?}. \
             If this is intentional, update this list."
        );
        assert_eq!(
            STYLE_REFERENCE_SOURCES.len(),
            2 * actual.len(),
            "every carrier should appear in exactly two parts"
        );

        // **Layer 3: the class column is pinned too.** Pinning only carrier
        // identity (layer 2) does not catch swapping two rows' classes while
        // keeping the row count the same — that mutation left the whole
        // workspace's test suite green, because the class column had
        // **no other mechanical owner** at the time.
        //
        // Same nature as layer 2: this is a **regression pin**, not a
        // property derived from the table itself. The 6 `NodeRef` rows are
        // separately pinned, row by row, by
        // `node_ref_class_matches_node_specs_exactly`; a twin row's class is
        // separately pinned by `twin_row_class_follows_a_total_function`.
        // This layer covers the half neither of those reaches: whether a
        // given carrier should be `KnownUnread` or `NotAReference`, which is
        // an ODF semantic judgment this repo has no way to derive — so it
        // can only be pinned by an explicit list.
        // (element, attribute, content-side class, styles-side class).
        type CarrierWithClasses = (
            (&'static str, &'static str),
            (&'static str, &'static str),
            &'static str,
            &'static str,
        );
        let actual_classes: BTreeSet<CarrierWithClasses> = STYLE_REFERENCE_SOURCES
            .iter()
            .filter(|source| source.part == CONTENT)
            .map(|source| {
                let twin = STYLE_REFERENCE_SOURCES
                    .iter()
                    .find(|other| {
                        other.part == STYLES
                            && other.element == source.element
                            && other.attribute == source.attribute
                    })
                    .expect(
                        "closure is guaranteed by reference_source_table_is_closed_under_part_swap",
                    );
                (
                    source.element,
                    source.attribute,
                    class_name(source.class),
                    class_name(twin.class),
                )
            })
            .collect();
        let frozen_classes: BTreeSet<CarrierWithClasses> = expected_carriers
            .iter()
            .map(|(ens, el, ans, at, content_class, styles_class)| {
                ((*ens, *el), (*ans, *at), *content_class, *styles_class)
            })
            .collect();
        let class_added: Vec<_> = actual_classes.difference(&frozen_classes).collect();
        let class_removed: Vec<_> = frozen_classes.difference(&actual_classes).collect();
        assert!(
            class_added.is_empty() && class_removed.is_empty(),
            "a carrier's class has diverged from the frozen expectation — actual {class_added:?} / expected {class_removed:?}. \
             If this is intentional, update this list."
        );
    }

    fn class_name(class: RefClass) -> &'static str {
        match class {
            RefClass::NodeRef => "NodeRef",
            RefClass::InheritedCell => "InheritedCell",
            RefClass::Chain => "Chain",
            RefClass::KnownUnread => "KnownUnread",
            RefClass::NotAReference => "NotAReference",
        }
    }

    /// The spec table's keys — element, kind, and style-reference attribute — are all unique.
    ///
    /// A duplicate `element` would make `node_spec()`'s linear lookup
    /// silently take the first row; a duplicate `kind` would make the
    /// response schema enum comparison meaningless.
    #[test]
    fn node_specs_elements_and_kinds_are_unique() {
        let mut elements: Vec<_> = NODE_SPECS.iter().map(|spec| spec.element).collect();
        let count = elements.len();
        elements.sort_unstable();
        elements.dedup();
        assert_eq!(elements.len(), count, "NODE_SPECS has a duplicate element");

        let mut kinds: Vec<_> = NODE_SPECS.iter().map(|spec| spec.kind).collect();
        kinds.sort_unstable();
        kinds.dedup();
        assert_eq!(kinds.len(), count, "NODE_SPECS has a duplicate kind");
    }

    /// `node_spec()` finds every row in the table by its element, and finds the right row.
    ///
    /// This replaces an earlier hand-written mirror test that proved
    /// ineffective — adding a kind without giving it a family
    /// still passed every existing test, because the mirror it checked
    /// against was **never consumed by production code**, unlike
    /// `node_spec()` itself. Now that family is carried by
    /// `NodeSpec.primary`, "a node with no family" isn't representable in
    /// the type, so no test needs to pin it separately.
    #[test]
    fn every_node_spec_row_is_found_by_its_own_element() {
        for spec in NODE_SPECS {
            let (namespace, local) = spec.element;
            let found = node_spec(namespace, local).expect("an element in the table must be found");
            assert_eq!(found.kind, spec.kind);
            assert_eq!(found.primary.attr, spec.primary.attr);
            assert_eq!(found.primary.family, spec.primary.family);
        }
        // Table rows, columns, and covered cells all produce independently
        // typed nodes. Custom shapes remain structural carriers only.
        for (local, kind, family) in [
            ("table-row", "table-row", "table-row"),
            ("table-column", "table-column", "table-column"),
            ("covered-table-cell", "covered-table-cell", "table-cell"),
        ] {
            let spec =
                node_spec(TABLE_NAMESPACE, local).expect("table-row/table-column must be found");
            assert_eq!(spec.kind, kind);
            assert_eq!(spec.primary.family, family);
            assert_eq!(spec.primary.attr, (TABLE_NAMESPACE, "style-name"));
        }
        assert!(node_spec(DRAW_NAMESPACE, "custom-shape").is_none());
    }

    /// `table:table-cell` and `table:table` read `table:style-name`, with a **non-empty** computed set.
    #[test]
    fn table_and_cell_read_table_style_name_with_nonempty_computed() {
        let projection = project("PROJECTION-STYLED-TABLE.odt");
        let cells: Vec<_> = projection
            .nodes
            .iter()
            .filter(|node| node.kind == "table-cell")
            .collect();
        // The base fixture has one 4-cell table (none with table:style-name);
        // this fixture injects 2 more cells (one carrying CELLA).
        assert_eq!(cells.len(), 6, "table:table-cell node count");
        assert_eq!(
            cells
                .iter()
                .filter(|node| node.style_name.as_deref() == Some("CELLA"))
                .count(),
            1,
            "exactly one cell should carry CELLA"
        );
        let styled = cells
            .iter()
            .find(|node| node.style_name.as_deref() == Some("CELLA"))
            .expect("a cell with table:style-name");
        assert!(
            styled.computed_properties.iter().any(|p| p.property_key
                == "style:table-cell-properties/fo:background-color"
                && p.value == "#ffff00"),
            "the cell's computed set must include table-cell-properties: {:?}",
            styled.computed_properties
        );

        let table = projection
            .nodes
            .iter()
            .find(|node| node.kind == "table" && node.style_name.as_deref() == Some("TBLA"))
            .expect("a table node with table:style-name");
        assert!(
            !table.computed_properties.is_empty(),
            "a table node's computed set must not be empty"
        );
    }

    /// `draw:frame` reads `draw:style-name`, with family `graphic`.
    #[test]
    fn frame_reads_draw_style_name_with_nonempty_computed() {
        let projection = project("PROJECTION-STYLED-FRAME.odt");
        let frame = projection
            .nodes
            .iter()
            .find(|node| node.kind == "frame" && node.style_name.as_deref() == Some("GRA"))
            .expect("a frame with draw:style-name");
        assert!(
            frame
                .computed_properties
                .iter()
                .any(|p| p.property_key == "style:graphic-properties/style:vertical-pos"),
            "the frame's computed set must include graphic-properties: {:?}",
            frame.computed_properties
        );
    }

    /// Paragraph text inside a drawing shape inherits the nearest strict
    /// ancestor's `draw:text-style-name`. The node's own style wins on key
    /// collisions, nested shapes replace the outer shape layer, and the
    /// paragraph default is appended once at the end.
    #[test]
    fn drawing_shape_text_style_is_a_paragraph_inheritance_layer() {
        let ns = K2_NS;
        let content = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content{ns} xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0">
 <office:automatic-styles>
  <style:style style:name="P1" style:family="paragraph"><style:paragraph-properties fo:text-align="start"/></style:style>
  <style:style style:name="P2" style:family="paragraph"><style:paragraph-properties fo:text-align="center" fo:margin-left="1cm"/><style:text-properties fo:font-size="20pt"/></style:style>
  <style:style style:name="P3" style:family="paragraph"><style:paragraph-properties fo:margin-right="2cm"/></style:style>
 </office:automatic-styles>
 <office:body><office:text>
  <draw:custom-shape draw:text-style-name="P2">
   <text:p text:style-name="P1">outer<draw:frame draw:text-style-name="P3"><draw:text-box><text:p text:style-name="P1">inner</text:p></draw:text-box></draw:frame></text:p>
  </draw:custom-shape>
 </office:text></office:body>
</office:document-content>"#
        );
        let styles = k2_styles(
            r#"<office:styles><style:default-style style:family="paragraph"><style:paragraph-properties fo:margin-bottom="3cm"/></style:default-style></office:styles>"#,
        );
        let projection =
            project_text_document(content.as_bytes(), styles.as_bytes(), &control()).unwrap();
        let properties = |excerpt: &str| -> BTreeMap<&str, &ComputedStyleProperty> {
            projection
                .nodes
                .iter()
                .find(|node| node.kind == "paragraph" && node.excerpt == excerpt)
                .unwrap_or_else(|| panic!("missing paragraph `{excerpt}`"))
                .computed_properties
                .iter()
                .map(|property| (property.property_key.as_str(), property))
                .collect()
        };

        let outer = properties("outerinner");
        assert_eq!(
            (
                outer["style:paragraph-properties/fo:text-align"]
                    .value
                    .as_str(),
                outer["style:paragraph-properties/fo:text-align"]
                    .style
                    .as_str()
            ),
            ("start", "P1")
        );
        assert_eq!(outer["style:text-properties/fo:font-size"].style, "P2");
        assert_eq!(
            (
                outer["style:paragraph-properties/fo:margin-bottom"]
                    .style
                    .as_str(),
                outer["style:paragraph-properties/fo:margin-bottom"].level
            ),
            ("default-style:paragraph", 2)
        );

        let inner = properties("inner");
        assert_eq!(
            inner["style:paragraph-properties/fo:margin-right"].style,
            "P3"
        );
        assert!(
            !inner.contains_key("style:paragraph-properties/fo:margin-left"),
            "the outer shape layer must not leak through a nested shape"
        );
    }

    /// A covered cell produces its own node and resolves the same table-cell
    /// family as an ordinary cell without changing the ordinary-cell count.
    #[test]
    fn covered_table_cell_produces_a_styled_node() {
        let plain = project("PROJECTION-STYLED-TABLE.odt");
        let covered = project("PROJECTION-COVERED-CELL.odt");
        let count = |projection: &DocumentProjection, kind: &str| {
            projection
                .nodes
                .iter()
                .filter(|node| node.kind == kind)
                .count()
        };
        assert_eq!(
            count(&covered, "table-cell"),
            count(&plain, "table-cell"),
            "covered cells must not be counted as ordinary table cells"
        );
        assert_eq!(count(&plain, "covered-table-cell"), 0);
        assert_eq!(count(&covered, "covered-table-cell"), 1);
        let node = covered
            .nodes
            .iter()
            .find(|node| node.kind == "covered-table-cell")
            .expect("the covered-cell node must exist");
        assert_eq!(node.style_name.as_deref(), Some("CELLA"));
        assert!(
            !node.computed_properties.is_empty(),
            "the covered cell must resolve its table-cell style"
        );
    }

    /// A column/row's `table:default-cell-style-name` retains the text-family
    /// fail-closed boundary because Writer has an additional table-level
    /// default that the projection does not model.
    #[test]
    fn default_cell_style_reference_fails_the_projection_closed() {
        for name in [
            "PROJECTION-COLUMN-DEFAULT.odt",
            "PROJECTION-ROW-DEFAULT.odt",
        ] {
            let error = try_project(name).unwrap_err();
            assert_eq!(
                error.diagnostic().code,
                "PROJECTION_UNSUPPORTED_CELL_DEFAULT_STYLE",
                "{name}"
            );
        }
    }

    #[test]
    fn projection_is_deterministic_for_the_same_input() {
        for name in FIXTURES {
            let first = project(name);
            let second = project(name);
            assert_eq!(first, second, "{name}");
        }
    }

    #[test]
    fn properties_are_sorted_by_key_and_nodes_by_document_order() {
        for name in FIXTURES {
            let projection = project(name);
            for node in &projection.nodes {
                let keys: Vec<&str> = node
                    .computed_properties
                    .iter()
                    .map(|property| property.property_key.as_str())
                    .collect();
                let mut sorted = keys.clone();
                sorted.sort_unstable();
                assert_eq!(keys, sorted, "{name} {}", node.address);
            }
        }
    }

    #[test]
    fn addresses_and_style_names_are_shapes_the_consumer_accepts() {
        for name in FIXTURES {
            let projection = project(name);
            for node in &projection.nodes {
                let segments: Vec<&str> = node.address.split('/').collect();
                assert!(segments.len() <= MAX_ADDRESS_DEPTH, "{name}");
                for segment in segments {
                    assert!(!segment.is_empty() && segment.len() <= 4, "{name}");
                    assert!(segment.chars().all(|c| c.is_ascii_digit()), "{name}");
                }
                if let Some(style_name) = node.style_name.as_deref() {
                    assert!(is_semantic_name(style_name), "{name} {style_name}");
                }
            }
        }
    }

    #[test]
    fn structural_markers_have_no_style_while_styled_nodes_resolve_a_chain() {
        let projection = project("STYLES-ODT-AUTOMATIC.odt");
        let mut saw_marker = false;
        let mut saw_styled = false;
        for node in &projection.nodes {
            match node.kind.as_str() {
                "frame" | "table" => {
                    saw_marker = true;
                    assert!(node.style_name.is_none(), "{}", node.address);
                    assert!(node.computed_properties.is_empty(), "{}", node.address);
                }
                _ => {
                    saw_styled |= !node.computed_properties.is_empty();
                }
            }
        }
        assert!(saw_marker && saw_styled);
    }

    #[test]
    fn provenance_fields_are_constrained_and_level_starts_at_zero() {
        for name in FIXTURES {
            let projection = project(name);
            for node in &projection.nodes {
                for property in &node.computed_properties {
                    assert!(matches!(
                        property.file.as_str(),
                        "content.xml" | "styles.xml"
                    ));
                    assert!(matches!(
                        property.origin.as_str(),
                        "style" | "default-style"
                    ));
                    assert!(property.level <= MAX_CHAIN_LEVEL);
                    if property.origin == "default-style" {
                        assert!(property.style.starts_with("default-style:"));
                    }
                }
            }
        }
    }

    #[test]
    fn stats_for_three_fixtures_match_recorded_baseline_counts() {
        // Recorded baseline node counts and automatic-style counts for these
        // three fixtures.
        //
        // `table:table-cell`, and later `table:table-row`/`table:table-column`,
        // started producing nodes after these fixtures were first recorded,
        // so `nodeCount` no longer equals the original baseline value: the
        // third column below is the **original baseline**, and the three
        // columns after it are the extra nodes each later kind expansion
        // added (table-cell/table-row/table-column). The recorded baseline
        // is not rewritten; instead "baseline + added" is spelled out
        // explicitly here, so every difference has to be accounted for
        // rather than silently absorbed into a new baseline number.
        let expected: [(&str, usize, usize, usize, usize, usize); 3] = [
            ("STYLES-ODT-AUTOMATIC.odt", 9, 6, 0, 0, 0),
            ("STYLES-ODT-CONVERTED-LIKE.odt", 18, 19, 0, 0, 0),
            ("STYLES-ODT-STYLE-CHAIN.odt", 13, 0, 4, 2, 1),
        ];
        for (name, archived_nodes, auto_styles, added_cells, added_rows, added_columns) in expected
        {
            let projection = project(name);
            let node_count = archived_nodes + added_cells + added_rows + added_columns;
            for (kind, added) in [
                ("table-cell", added_cells),
                ("table-row", added_rows),
                ("table-column", added_columns),
            ] {
                assert_eq!(
                    projection
                        .nodes
                        .iter()
                        .filter(|node| node.kind == kind)
                        .count(),
                    added,
                    "{name} {kind} node count"
                );
            }
            assert_eq!(projection.stats.node_count, node_count, "{name} nodeCount");
            assert_eq!(
                projection.stats.auto_content_styles, auto_styles,
                "{name} autoContentStyles"
            );
            assert!(projection.stats.unresolved_style_refs.is_empty(), "{name}");
            assert_eq!(projection.stats.style_cycles, 0, "{name}");
            assert_eq!(projection.stats.skipped_unmapped_properties, 0, "{name}");
        }
    }

    #[test]
    fn presentation_frame_style_is_the_third_paragraph_inheritance_segment() {
        const NS: &str = concat!(
            r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
            r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
            r#" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#,
            r#" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0""#,
            r#" xmlns:presentation="urn:oasis:names:tc:opendocument:xmlns:presentation:1.0""#,
            r#" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0""#,
        );
        let styles = format!(
            r#"<?xml version="1.0"?><office:document-styles{NS}>
<office:styles>
 <style:style style:name="FrameText" style:family="presentation"><style:paragraph-properties fo:margin-left="3pt"/></style:style>
 <style:default-style style:family="paragraph"><style:text-properties fo:font-size="10pt"/></style:default-style>
</office:styles></office:document-styles>"#
        );
        let content = format!(
            r#"<?xml version="1.0"?><office:document-content{NS}>
<office:automatic-styles>
 <style:style style:name="Own" style:family="paragraph"><style:paragraph-properties fo:line-height="120%"/></style:style>
 <style:style style:name="ShapeText" style:family="paragraph"><style:paragraph-properties fo:text-align="center"/></style:style>
</office:automatic-styles>
<office:body><office:presentation><draw:page><draw:frame draw:text-style-name="ShapeText" presentation:style-name="FrameText"><draw:text-box><text:p text:style-name="Own">slide text</text:p></draw:text-box></draw:frame></draw:page></office:presentation></office:body>
</office:document-content>"#
        );
        let projection =
            project_text_document(content.as_bytes(), styles.as_bytes(), &control()).unwrap();
        assert_eq!(projection.document_family, "presentation");
        let paragraph = projection
            .nodes
            .iter()
            .find(|node| node.kind == "paragraph")
            .expect("presentation paragraph");
        let by_key: BTreeMap<&str, (&str, usize)> = paragraph
            .computed_properties
            .iter()
            .map(|property| {
                (
                    property.property_key.as_str(),
                    (property.style.as_str(), property.level),
                )
            })
            .collect();
        assert_eq!(
            by_key["style:paragraph-properties/fo:line-height"],
            ("Own", 0)
        );
        assert_eq!(
            by_key["style:paragraph-properties/fo:text-align"],
            ("ShapeText", 1)
        );
        assert_eq!(
            by_key["style:paragraph-properties/fo:margin-left"],
            ("FrameText", 2)
        );
        assert_eq!(
            by_key["style:text-properties/fo:font-size"],
            ("default-style:paragraph", 3)
        );
    }

    #[test]
    fn presentation_refuses_drawing_page_text_properties_in_either_part() {
        const NS: &str = concat!(
            r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
            r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
            r#" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#,
            r#" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0""#,
        );
        let clean_content = format!(
            r#"<?xml version="1.0"?><office:document-content{NS}><office:automatic-styles/><office:body><office:presentation><text:p>x</text:p></office:presentation></office:body></office:document-content>"#
        );
        let clean_styles = format!(
            r#"<?xml version="1.0"?><office:document-styles{NS}><office:styles/></office:document-styles>"#
        );
        let unsafe_style = r##"<style:style style:name="Page" style:family="drawing-page"><style:text-properties fo:color="#000000"/></style:style>"##;
        let content_with_style = clean_content.replace(
            "<office:automatic-styles/>",
            &format!("<office:automatic-styles>{unsafe_style}</office:automatic-styles>"),
        );
        let styles_with_style = clean_styles.replace(
            "<office:styles/>",
            &format!("<office:styles>{unsafe_style}</office:styles>"),
        );
        for (content, styles) in [
            (content_with_style.as_str(), clean_styles.as_str()),
            (clean_content.as_str(), styles_with_style.as_str()),
        ] {
            let error = project_text_document(content.as_bytes(), styles.as_bytes(), &control())
                .unwrap_err();
            assert_eq!(
                error.diagnostic().code,
                "PROJECTION_UNSUPPORTED_DRAWING_PAGE_TEXT_STYLE"
            );
        }
    }

    const CELL_DEFAULT_NS: &str = concat!(
        r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
        r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
        r#" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0""#,
        r#" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#,
        r#" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0""#,
    );

    fn project_cell_defaults(body: &str) -> Result<DocumentProjection> {
        let content = format!(
            r##"<?xml version="1.0"?><office:document-content{CELL_DEFAULT_NS}>
<office:automatic-styles>
 <style:style style:name="ColA" style:family="table-cell"><style:table-cell-properties fo:background-color="#aaaaaa"/></style:style>
 <style:style style:name="ColB" style:family="table-cell"><style:table-cell-properties fo:background-color="#bbbbbb"/></style:style>
 <style:style style:name="Row" style:family="table-cell"><style:table-cell-properties fo:background-color="#cccccc"/></style:style>
 <style:style style:name="Own" style:family="table-cell"><style:table-cell-properties fo:background-color="#dddddd"/></style:style>
</office:automatic-styles>
<office:body><office:presentation>{body}</office:presentation></office:body>
</office:document-content>"##
        );
        let styles = format!(
            r#"<?xml version="1.0"?><office:document-styles{CELL_DEFAULT_NS}><office:styles/></office:document-styles>"#
        );
        project_text_document(content.as_bytes(), styles.as_bytes(), &control())
    }

    #[test]
    fn presentation_empty_style_reference_attribute_set_is_exact() {
        for attribute_name in PRESENTATION_EMPTY_STYLE_REFERENCES {
            assert_eq!(
                effective_style_reference(true, *attribute_name, Some("")),
                None,
                "{attribute_name:?}"
            );
            assert_eq!(
                effective_style_reference(false, *attribute_name, Some("")),
                Some(""),
                "text documents retain the existing behavior for {attribute_name:?}"
            );
            assert_eq!(
                effective_style_reference(true, *attribute_name, Some("Named")),
                Some("Named"),
                "non-empty presentation references remain references for {attribute_name:?}"
            );
        }
        for excluded in [
            (STYLE_NAMESPACE, "list-style-name"),
            (STYLE_NAMESPACE, "master-page-name"),
        ] {
            assert_eq!(
                effective_style_reference(true, excluded, Some("")),
                Some(""),
                "{excluded:?} has empty-value semantics distinct from absence"
            );
        }
    }

    #[test]
    fn presentation_empty_style_references_project_like_absent_attributes() {
        let content_with_empty = format!(
            r#"<?xml version="1.0"?><office:document-content{CELL_DEFAULT_NS}>
<office:automatic-styles/>
<office:body><office:presentation>
 <table:table table:style-name="">
  <table:table-column table:default-cell-style-name=""/>
  <table:table-row table:default-cell-style-name="">
   <table:covered-table-cell table:style-name=""/>
   <table:table-cell><text:p text:style-name="" text:cond-style-name="">a<text:a text:style-name="" text:visited-style-name="">b</text:a></text:p></table:table-cell>
  </table:table-row>
 </table:table>
</office:presentation></office:body>
</office:document-content>"#
        );
        let content_without_empty = format!(
            r#"<?xml version="1.0"?><office:document-content{CELL_DEFAULT_NS}>
<office:automatic-styles/>
<office:body><office:presentation>
 <table:table>
  <table:table-column/>
  <table:table-row>
   <table:covered-table-cell/>
   <table:table-cell><text:p>a<text:a>b</text:a></text:p></table:table-cell>
  </table:table-row>
 </table:table>
</office:presentation></office:body>
</office:document-content>"#
        );
        let styles_with_empty = format!(
            r#"<?xml version="1.0"?><office:document-styles{CELL_DEFAULT_NS}>
<office:styles>
 <style:page-layout style:name="Layout"><style:page-layout-properties style:register-truth-ref-style-name=""/></style:page-layout>
 <table:table-template table:name="Template"><table:body table:paragraph-style-name=""/></table:table-template>
</office:styles>
</office:document-styles>"#
        );
        let styles_without_empty = format!(
            r#"<?xml version="1.0"?><office:document-styles{CELL_DEFAULT_NS}>
<office:styles>
 <style:page-layout style:name="Layout"><style:page-layout-properties/></style:page-layout>
 <table:table-template table:name="Template"><table:body/></table:table-template>
</office:styles>
</office:document-styles>"#
        );

        assert_eq!(
            project_text_document(
                content_with_empty.as_bytes(),
                styles_with_empty.as_bytes(),
                &control(),
            )
            .unwrap(),
            project_text_document(
                content_without_empty.as_bytes(),
                styles_without_empty.as_bytes(),
                &control(),
            )
            .unwrap()
        );
    }

    #[test]
    fn presentation_empty_list_style_name_keeps_its_existing_meaning() {
        let content = format!(
            r#"<?xml version="1.0"?><office:document-content{CELL_DEFAULT_NS}>
<office:automatic-styles/>
<office:body><office:presentation><text:p text:style-name="NoList">x</text:p></office:presentation></office:body>
</office:document-content>"#
        );
        let styles = format!(
            r#"<?xml version="1.0"?><office:document-styles{CELL_DEFAULT_NS}>
<office:styles>
 <style:style style:name="WithList" style:family="paragraph" style:list-style-name="List"><style:paragraph-properties fo:margin-left="1cm"/></style:style>
 <style:style style:name="NoList" style:family="paragraph" style:parent-style-name="WithList" style:list-style-name=""/>
</office:styles>
</office:document-styles>"#
        );
        let projection =
            project_text_document(content.as_bytes(), styles.as_bytes(), &control()).unwrap();
        let margin = &projection.nodes[0]
            .effective_indents
            .as_ref()
            .unwrap()
            .margin_left;
        assert_eq!(margin.centipoints, Some(2835));
        assert_eq!(margin.unresolved, None);
    }

    #[test]
    fn presentation_cell_defaults_equal_explicit_cell_styles() {
        let defaults = r#"
<table:table>
 <table:table-column-group><table:table-columns>
  <table:table-column table:number-columns-repeated="2" table:default-cell-style-name="ColA"/>
  <table:table-column table:default-cell-style-name="ColB"/>
 </table:table-columns></table:table-column-group>
 <table:table-row-group>
  <table:table-row table:number-rows-repeated="2" table:default-cell-style-name="Row">
   <table:table-cell><text:p>row</text:p></table:table-cell>
   <table:covered-table-cell/>
   <table:table-cell table:style-name="Own"><text:p>own</text:p></table:table-cell>
  </table:table-row>
  <table:table-row table:default-cell-style-name="">
   <table:covered-table-cell table:number-columns-repeated="2"/>
   <table:table-cell><text:p>column-b</text:p></table:table-cell>
  </table:table-row>
  <table:table-row><table:table-cell><text:p>reset-column-a</text:p></table:table-cell></table:table-row>
  <table:table-row table:default-cell-style-name="Row"><table:table-cell><text:p>row-beats-column</text:p></table:table-cell></table:table-row>
 </table:table-row-group>
</table:table>"#;
        let explicit = r#"
<table:table>
 <table:table-column-group><table:table-columns>
  <table:table-column table:number-columns-repeated="2"/>
  <table:table-column/>
 </table:table-columns></table:table-column-group>
 <table:table-row-group>
  <table:table-row table:number-rows-repeated="2">
   <table:table-cell table:style-name="Row"><text:p>row</text:p></table:table-cell>
   <table:covered-table-cell/>
   <table:table-cell table:style-name="Own"><text:p>own</text:p></table:table-cell>
  </table:table-row>
  <table:table-row>
   <table:covered-table-cell table:number-columns-repeated="2"/>
   <table:table-cell table:style-name="ColB"><text:p>column-b</text:p></table:table-cell>
  </table:table-row>
  <table:table-row><table:table-cell table:style-name="ColA"><text:p>reset-column-a</text:p></table:table-cell></table:table-row>
  <table:table-row><table:table-cell table:style-name="Row"><text:p>row-beats-column</text:p></table:table-cell></table:table-row>
 </table:table-row-group>
</table:table>"#;
        assert_eq!(
            project_cell_defaults(defaults).unwrap(),
            project_cell_defaults(explicit).unwrap()
        );
    }

    #[test]
    fn presentation_refuses_ambiguous_carried_row_default() {
        let body = r#"<table:table>
 <table:table-row table:default-cell-style-name="Row"><table:table-cell table:style-name="Own"/></table:table-row>
 <table:table-row><table:table-cell/></table:table-row>
</table:table>"#;
        let error = project_cell_defaults(body).unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            "PROJECTION_AMBIGUOUS_CARRIED_ROW_DEFAULT"
        );
    }

    #[test]
    fn styles_part_automatic_properties_are_counted_only_for_presentations() {
        const NS: &str = concat!(
            r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
            r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
            r#" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#,
            r#" xmlns:vendor="urn:example:projection-test""#,
        );
        let styles = format!(
            r#"<?xml version="1.0"?><office:document-styles{NS}><office:styles/><office:automatic-styles><style:style style:name="Unused" style:family="paragraph"><style:text-properties vendor:flag="yes"/></style:style></office:automatic-styles></office:document-styles>"#
        );
        let content = |family: &str| {
            format!(
                r#"<?xml version="1.0"?><office:document-content{NS}><office:automatic-styles/><office:body><office:{family}><text:p>x</text:p></office:{family}></office:body></office:document-content>"#
            )
        };
        let text = content("text");
        let presentation = content("presentation");
        let text_projection =
            project_text_document(text.as_bytes(), styles.as_bytes(), &control()).unwrap();
        let presentation_projection =
            project_text_document(presentation.as_bytes(), styles.as_bytes(), &control()).unwrap();
        assert_eq!(text_projection.stats.skipped_unmapped_properties, 0);
        assert_eq!(presentation_projection.stats.skipped_unmapped_properties, 1);
    }

    #[test]
    fn non_text_family_document_is_rejected() {
        let content = br#"<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"><office:body><office:spreadsheet/></office:body></office:document-content>"#;
        let styles = br#"<?xml version="1.0"?><office:document-styles xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"><office:styles/></office:document-styles>"#;
        let error = project_text_document(content, styles, &control()).unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            "PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED"
        );
    }
}
