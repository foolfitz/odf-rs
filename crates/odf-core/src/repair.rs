//! XML-layer mechanics for repair operations.
//!
//! The difference from [`crate::operations`] / [`crate::style_operations`]
//! is purely one of **contract**, not mechanism: a repair operation
//! additionally declares a **measurable metric** (`G-2`) and declares which
//! parts it rewrites (`G-1` enforces this). The metric is supplied by the
//! operation and measured and compared by the engine — an operation that
//! cannot claim a measurable improvement may not become a repair operation.
//!
//! Production repairs and the feature-gated test operation share these
//! mechanics, while protocol registration decides which variants callers may
//! request.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use xot::{Node, Value, Xot};

use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::limits::{ExecutionControl, ResourceCondition, classify_resource_code};
use crate::projection::{DocumentProjection, project_text_document};
use crate::xml::{preflight_xml, preflight_xml_for_part};

const CONFIG_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:config:1.0";
const FO_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0";
const OFFICE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const OOO_NAMESPACE: &str = "http://openoffice.org/2004/office";
const STYLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:style:1.0";
const TABLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:table:1.0";
const TEXT_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";

/// Direction of a repair metric. Only `Decreasing` exists today; adding a
/// new direction requires its own justification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MetricDirection {
    Decreasing,
}

impl MetricDirection {
    /// `G-2`: strict improvement. An equal value counts as no improvement.
    /// Running an idempotent repair a second time is expected to report no
    /// improvement — that is the termination signal for a convergence loop,
    /// not an error.
    #[must_use]
    pub const fn improved(self, before: u64, after: u64) -> bool {
        match self {
            Self::Decreasing => after < before,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairMetric {
    pub name: String,
    pub direction: MetricDirection,
    pub before: u64,
    /// Also measured during the `plan` phase, so a plan can preview the
    /// expected delta before the repair actually runs.
    pub after: u64,
}

/// A repair operation.
///
/// `ExperimentalDropUnusedParagraphStyles` is a **test-only operation**:
/// registered only in test builds, and must never appear in production
/// capabilities.
/// Automatic style family that a repair operation can act on.
///
/// The fence is decided by whether the projection actually computes a
/// computed style for that family — `projection.rs`'s `NODE_SPECS` records
/// `paragraph` for `text:p` / `text:h` and `text` for `text:span`. Extending
/// this enum requires its own design review: projection coverage is
/// **necessary but not sufficient** for this fence — the reference table
/// also lists a `graphic` family that is not in this enum yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StyleFamily {
    Paragraph,
    Text,
    /// `table-cell`. Both automatic-style operations accept ordinary and
    /// covered table-cell carriers. All public entry points share the same
    /// classification, scanning, precondition, and postcondition logic.
    TableCell,
    /// `table-row`. Both automatic-style operations accept this family. Its
    /// only rewritable carrier is `table:table-row/@table:style-name`;
    /// extension-namespace rows remain outside the repair fence.
    TableRow,
    /// `table-column`. All three automatic-style operations accept this
    /// family. Its only rewritable carrier is
    /// `table:table-column/@table:style-name`, wherever the column sits
    /// (directly in the table or inside a column group, header, or columns
    /// container — the projection walks all of them). A column with
    /// `table:number-columns-repeated` is one carrier. Extension-namespace
    /// columns remain outside the repair fence, as extension-namespace rows
    /// do for `table-row`.
    TableColumn,
    /// `table`. All three automatic-style operations accept this family.
    /// Its only rewritable carrier is `table:table/@table:style-name`;
    /// `loext:table` remains outside the repair fence. A table's own
    /// `table:name` is not a style reference, even when a generator names
    /// the table after its automatic style, so neither the convergence gate
    /// nor the deletion scan counts it.
    Table,
}

impl StyleFamily {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Paragraph => "paragraph",
            Self::Text => "text",
            Self::TableCell => "table-cell",
            Self::TableRow => "table-row",
            Self::TableColumn => "table-column",
            Self::Table => "table",
        }
    }

    /// The (element QName, attribute QName) pairs that carry a reference for
    /// this family — the carriers the projection actually reads style
    /// references from (`projection.rs`'s `NODE_SPECS`). This is how "a
    /// reference the projection can see" is defined.
    ///
    /// The return value is a flat sequence of QNames, where each adjacent
    /// pair is, in order, the element and the attribute of the same
    /// carrier. Every call site must match on both halves of the same pair
    /// together and must never form a cross product between pairs. This is
    /// a property that must hold at each call site individually, not a
    /// count of call sites — the number of call sites that rely on
    /// `carriers()` (`visible_users()`, the visible-reference test, and the
    /// rewritable-position sets used elsewhere) has grown over time and
    /// should not be assumed fixed. Call sites can be enumerated with
    /// `grep -n '\.carriers()' crates/odf-core/src/repair.rs`.
    ///
    /// Both table-cell element kinds use `table:style-name`; matching the
    /// full element QName keeps ordinary and covered cells in the same family
    /// without admitting unrelated carriers that use the same attribute.
    const fn carriers(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Paragraph => &[
                (TEXT_NAMESPACE, "p"),
                (TEXT_NAMESPACE, "style-name"),
                (TEXT_NAMESPACE, "h"),
                (TEXT_NAMESPACE, "style-name"),
            ],
            Self::Text => &[(TEXT_NAMESPACE, "span"), (TEXT_NAMESPACE, "style-name")],
            Self::TableCell => &[
                (TABLE_NAMESPACE, "table-cell"),
                (TABLE_NAMESPACE, "style-name"),
                (TABLE_NAMESPACE, "covered-table-cell"),
                (TABLE_NAMESPACE, "style-name"),
                (TABLE_NAMESPACE, "table-row"),
                (TABLE_NAMESPACE, "default-cell-style-name"),
                (TABLE_NAMESPACE, "table-column"),
                (TABLE_NAMESPACE, "default-cell-style-name"),
            ],
            Self::TableRow => &[
                (TABLE_NAMESPACE, "table-row"),
                (TABLE_NAMESPACE, "style-name"),
            ],
            // Only the OASIS element. `loext:table-column` also carries a
            // `table:style-name`, but the projection does not read it (it is
            // classified as known and unread), so the computed-style
            // postcondition could not see a rewrite there. Carriers stay at
            // positions the projection reads, as `loext:table-row` stays out
            // of the `table-row` carriers.
            Self::TableColumn => &[
                (TABLE_NAMESPACE, "table-column"),
                (TABLE_NAMESPACE, "style-name"),
            ],
            // Only the OASIS element, for the same reason as columns:
            // `loext:table` also carries a `table:style-name`, but the
            // projection classifies it as known and unread, so a rewrite
            // there would be invisible to the computed-style postcondition.
            // The attribute is `table:style-name`, never `table:name`: the
            // name is the table's identity, not a style reference.
            Self::Table => &[(TABLE_NAMESPACE, "table"), (TABLE_NAMESPACE, "style-name")],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum RepairOperation {
    /// Deletes automatic styles in `content.xml` that have no reference.
    /// From v2 on, the family is specified by the request; the current fence
    /// is paragraph, text, table-cell, table-row, table-column, or table.
    DeleteUnusedAutomaticStyles { style_family: StyleFamily },
    /// Converges the users of a group of fully duplicate automatic styles
    /// onto a single canonical style. **Does not delete any definitions**
    /// (that is `DeleteUnusedAutomaticStyles`'s job).
    ConvergeDuplicateAutomaticStyles { style_family: StyleFamily },
    /// Deletes named styles that sit directly under `office:styles` in
    /// `styles.xml`, match the converted-document fingerprint, **and** have
    /// zero references anywhere in the package. The first repair operation
    /// to act on **named styles**, and the first to act on **`styles.xml`**.
    DeleteUnusedConvertedNamedStyles,
    ExperimentalDropUnusedParagraphStyles {
        /// Test-only: additionally rewrites an **undeclared** part, to
        /// exercise `G-1`. A production repair operation must never have a
        /// parameter like this.
        sabotage_part: Option<String>,
    },
    /// Renames named styles that sit directly under `office:styles` in
    /// `styles.xml`, match the converted-document fingerprint, **and have
    /// at least one reference**, and rewrites all of their references. The
    /// fourth production repair operation, and the first that **changes
    /// references without changing the number of definitions** (the
    /// `delete` operations delete definitions; this operation only renames).
    RenameConvertedNamedStyles,
    /// The fifth production repair operation. Removes surplus identical
    /// definitions with the same name and family
    /// from the first `office:automatic-styles` container, keeping the first
    /// copy in document order. References are left unchanged.
    ///
    /// This is separate from convergence, which rewrites users without
    /// deleting definitions, and unused-style deletion, which removes
    /// definitions only after they have no users.
    DeleteDuplicateAutomaticStyleDefinitions { style_family: StyleFamily },
    /// Makes the two Word-compatibility settings reachable from an otherwise
    /// unowned `settings.xml` configuration tree.
    BindDocumentSettings,
    /// Completes text-grid declarations whose line pitch can be derived from
    /// the enclosing page layout.
    CompleteLayoutGrid,
    /// Writes `AddExternalLeading=false` into a `settings.xml` whose honoured
    /// configuration set turns `MsWordCompGridMetrics` on, and changes nothing
    /// else. LibreOffice sets that flag on every DOC/DOCX import; under it,
    /// fonts that declare a CJK code page are scaled to 1.27 times their
    /// height and the font's external leading is still added on top.
    DisableExternalLeadingUnderWordGridMetrics,
}

impl RepairOperation {
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::DeleteUnusedAutomaticStyles { .. } => "delete_unused_automatic_styles",
            Self::ConvergeDuplicateAutomaticStyles { .. } => "converge_duplicate_automatic_styles",
            Self::DeleteUnusedConvertedNamedStyles => "delete_unused_converted_named_styles",
            Self::ExperimentalDropUnusedParagraphStyles { .. } => {
                "experimental_drop_unused_paragraph_styles"
            }
            Self::RenameConvertedNamedStyles => "rename_converted_named_styles",
            Self::DeleteDuplicateAutomaticStyleDefinitions { .. } => {
                "delete_duplicate_automatic_style_definitions"
            }
            Self::BindDocumentSettings => "bind_document_settings",
            Self::CompleteLayoutGrid => "complete_layout_grid",
            Self::DisableExternalLeadingUnderWordGridMetrics => {
                "disable_external_leading_under_word_grid_metrics"
            }
        }
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        match self {
            // v3: widening the domain of `automatic_style_ledger()` turned
            // documents where the same `(family, name)` key appears in more
            // than one container from falsely rejected into accepted —
            // expanding the acceptance surface. Witness: a cross-container
            // unreferenced-style construction.
            // v4: the family test now keys off direct children of
            // `office:body`, so a decoy `office:text` on a spreadsheet is
            // rejected instead of accepted — narrowing the acceptance
            // surface.
            // v5: completing the classification table symmetrically across
            // parts let the projection gate admit 39 previously-rejected
            // documents, turning `REPAIR_POSTCONDITION_PROJECTION_FAILED`
            // into `success` / `REPAIR_METRIC_NOT_IMPROVED` — expanding the
            // acceptance surface. Measured on a 3,211-document population:
            // 39 documents flipped (across both families).
            // v6: extending the classification table to 172 rows let the
            // projection gate admit another 328 documents — expanding the
            // acceptance surface.
            // v7: classifying `DEFLATE_LEVEL_HINT_NORMALIZATION` as a known
            // header variation turned a batch of sources that used to be
            // rejected by `PRESERVE_CONTAINER_UNCLASSIFIED_DIFF` into
            // accepted ones — expanding the acceptance surface.
            // v8: routing version detection through odfvalidator's rules
            // turned a class of sources that used to be rejected as
            // `SOURCE_DOCUMENT_INVALID` into accepted ones — expanding the
            // acceptance surface.
            // v9: accepting the `table-cell` family expands the acceptance
            // surface.
            // v10: accepting the `table-row` family expands the operation's
            // request and rewrite domain.
            // v11: reading drawing-shape paragraph-style inheritance changes
            // the reference gate used to decide whether a source is safe.
            // v12: accepting presentation bodies expands the operation's
            // source-document family while retaining the existing style families.
            // v13: non-empty row and column defaults are table-cell references,
            // expanding the accepted input and reference domain for presentations.
            // v14: presentation empty style references no longer block source
            // projection and never count as users.
            // v15: accepting the `table-column` family expands the operation's
            // request and deletion domain.
            // v16: accepting the `table` family expands the request and
            // deletion domain, and the reference scan no longer counts
            // `table:table/@table:name`, so in every accepted family a style
            // named only by a table's name becomes deletable.
            Self::DeleteUnusedAutomaticStyles { .. } => 16,
            // v2: the fingerprint definition changed.
            // v3: a new gate clause turns a previously accepted mixed-content
            // input into a rejection. **This value must stay in sync with
            // `schemas/operations/registry.json`**, which is the source of
            // `operations[].operationVersion` in responses — letting the two
            // drift apart would silently ship a contract mismatch such as
            // "request v3, response v2". A dedicated consistency test pins
            // this.
            // v4: a gate clause whose acceptance-narrowing effect had not yet
            // been demonstrated on real documents is bumped anyway, on the
            // principle that when in doubt you bump the version — bumping
            // unnecessarily costs a bounded amount of administrative
            // overhead, while failing to bump ships a contract defect.
            // v5: widening the domain of `automatic_style_ledger()` turns a
            // carrier nested inside the definition subtree of a second (or
            // later) container, whose reference name is in the rename map,
            // from `success` into a rejection — narrowing the acceptance
            // surface.
            // v6: same change as v5, applied again after the family test was
            // revised.
            // v7: completing the classification table has two effects here:
            // it lets the projection gate admit more documents (as above),
            // and it also grows the domain of the gate clause itself from 35
            // to 40 rows (all of them fail-closed for lack of a family
            // annotation), making the gate stricter. On the measured
            // population all 39 flips came from the more permissive
            // projection side; the stricter-gate side flipped zero documents
            // in this corpus, but its effect is directly visible in the
            // gate's own domain, so the version is bumped anyway.
            // v8: both of the v7 mechanisms recur after the classification
            // table is extended again — the projection gate admits 328 more
            // documents, and the gate clause's domain grows from 40 to 63
            // rows.
            // v9: same header-classification relaxation as
            // `DeleteUnusedAutomaticStyles` — expanding the acceptance
            // surface.
            // v10: same version-routing change as above — expanding the
            // acceptance surface.
            // v11: the gate clause's parent domain drops two positions —
            // expanding the acceptance surface.
            // v12: accepting the `table-cell` family — expanding the
            // acceptance surface.
            // v13: projecting covered cells makes their table-cell reference
            // family determinate instead of fail-closed.
            // v14: covered cells become rewritable table-cell carriers, so
            // they participate in the metric and canonical-name rewrite.
            // v15: accepting the `table-row` family expands the operation's
            // request and rewrite domain.
            // v16: reading drawing-shape paragraph-style inheritance changes
            // the reference gate used to decide whether a source is safe.
            // v17: accepting presentation bodies expands the operation's
            // source-document family while retaining the existing style families.
            // v18: non-empty row and column defaults are counted and rewritten
            // as table-cell references in presentations.
            // v19: presentation empty style references no longer block source
            // projection and never enter the convergence metric or rewrite set.
            // v20: accepting the `table-column` family expands the operation's
            // request and rewrite domain.
            // v21: accepting the `table` family expands the request and
            // rewrite domain, and clause 7 no longer treats
            // `table:table/@table:name` as a possible reference, turning
            // sources whose tables are named after a group member from a
            // rejection into success.
            Self::ConvergeDuplicateAutomaticStyles { .. } => 21,
            // v1: first version. **This value must stay in sync with
            // `schemas/operations/registry.json`** (same note as for
            // `ConvergeDuplicateAutomaticStyles`: that file is the source of
            // `operations[].operationVersion` in responses, and letting the
            // two drift would silently ship a contract mismatch such as
            // "request v1, response v0").
            // v2: reclassifying XML parts by their manifest-declared media
            // type instead of sniffing bytes changes which documents make up
            // the corpus — changing the acceptance surface. Witness: a
            // constructed part declared as `text/xml` in the manifest whose
            // first `<` lands at byte 65, containing the only reference to a
            // style; v1 cannot see that reference and deletes a style that
            // is genuinely referenced, while v2 can see it and keeps the
            // style.
            // v3: same header-classification relaxation as above —
            // expanding the acceptance surface.
            // v4: same version-routing change as above — expanding the
            // acceptance surface.
            Self::DeleteUnusedConvertedNamedStyles => 4,
            Self::ExperimentalDropUnusedParagraphStyles { .. } => 0,
            // v1: first version. **This value must stay in sync with
            // `schemas/operations/registry.json`** (same note as for
            // `ConvergeDuplicateAutomaticStyles`).
            // v2: extending the classification table to 172 rows grows the
            // rewrite domain of `rewrite_renamed_part()` from 80 triples to
            // 126 — for the same input, with both sides of the request
            // identical byte-for-byte and `plan` succeeding on both sides,
            // the *published artifact bytes differ* (before the extension
            // the reference in question was left dangling; after, it gets
            // rewritten).
            // v3: same header-classification relaxation as above —
            // expanding the acceptance surface.
            // v4: same version-routing change as above — expanding the
            // acceptance surface.
            Self::RenameConvertedNamedStyles => 4,
            // v1 starts with the measured table-cell and table-row fence.
            // v2: the fence also accepts table-column and table, where
            // generators write the same automatic style name more than once —
            // expanding the acceptance surface. The semantics are unchanged.
            Self::DeleteDuplicateAutomaticStyleDefinitions { .. } => 2,
            Self::BindDocumentSettings
            | Self::CompleteLayoutGrid
            | Self::DisableExternalLeadingUnderWordGridMetrics => 1,
        }
    }

    #[must_use]
    pub const fn metric_name(&self) -> &'static str {
        match self {
            Self::DeleteUnusedAutomaticStyles { .. } => "unreferencedAutomaticStyles",
            Self::ConvergeDuplicateAutomaticStyles { .. } => "nonCanonicalDuplicateStyleReferences",
            Self::DeleteUnusedConvertedNamedStyles => "convertedNamedStyles",
            Self::ExperimentalDropUnusedParagraphStyles { .. } => "unusedParagraphAutomaticStyles",
            Self::RenameConvertedNamedStyles => "convertedNamedStyles",
            Self::DeleteDuplicateAutomaticStyleDefinitions { .. } => {
                "redundantIdenticalStyleDefinitions"
            }
            Self::BindDocumentSettings => "missingOrUnreachableWordCompatItems",
            Self::CompleteLayoutGrid => "incompleteTextGridDeclarations",
            Self::DisableExternalLeadingUnderWordGridMetrics => {
                "externalLeadingUnderWordGridMetrics"
            }
        }
    }

    #[must_use]
    pub const fn metric_direction(&self) -> MetricDirection {
        match self {
            Self::DeleteUnusedAutomaticStyles { .. } => MetricDirection::Decreasing,
            Self::ConvergeDuplicateAutomaticStyles { .. } => MetricDirection::Decreasing,
            Self::DeleteUnusedConvertedNamedStyles => MetricDirection::Decreasing,
            Self::ExperimentalDropUnusedParagraphStyles { .. } => MetricDirection::Decreasing,
            Self::RenameConvertedNamedStyles => MetricDirection::Decreasing,
            Self::DeleteDuplicateAutomaticStyleDefinitions { .. } => MetricDirection::Decreasing,
            Self::BindDocumentSettings
            | Self::CompleteLayoutGrid
            | Self::DisableExternalLeadingUnderWordGridMetrics => MetricDirection::Decreasing,
        }
    }

    /// The set of parts this operation **declares** it rewrites; `G-1`
    /// enforces byte-for-byte preservation of every other part.
    #[must_use]
    pub fn declared_parts(&self) -> Vec<String> {
        match self {
            Self::DeleteUnusedAutomaticStyles { .. } => vec!["content.xml".to_owned()],
            Self::ConvergeDuplicateAutomaticStyles { .. } => vec!["content.xml".to_owned()],
            // The **only operation that declares `styles.xml`**.
            // `content.xml` being left byte-for-byte untouched is enforced
            // by `G-1` — this is the one place where "which part did it
            // declare" first becomes something that can be wrong, since
            // every other operation only ever touches `content.xml`.
            Self::DeleteUnusedConvertedNamedStyles => vec!["styles.xml".to_owned()],
            Self::ExperimentalDropUnusedParagraphStyles { .. } => vec!["content.xml".to_owned()],
            // **The first operation to declare two parts**: it declares
            // styles in `styles.xml` and references in `content.xml`, so
            // (a), (b), and (c) belong to two different trees.
            Self::RenameConvertedNamedStyles => {
                vec!["styles.xml".to_owned(), "content.xml".to_owned()]
            }
            Self::DeleteDuplicateAutomaticStyleDefinitions { .. } => {
                vec!["content.xml".to_owned()]
            }
            Self::BindDocumentSettings | Self::DisableExternalLeadingUnderWordGridMetrics => {
                vec!["settings.xml".to_owned()]
            }
            Self::CompleteLayoutGrid => vec!["styles.xml".to_owned()],
        }
    }

    /// Whether this operation needs a **whole-package** reference corpus
    /// (every well-formed XML entry in the package, not just
    /// `content.xml` / `styles.xml`).
    ///
    /// Operations that only need the two standard XML parts should not pay
    /// this cost: collecting every entry is not free for a package with
    /// 10,000 entries (an O(N²) pitfall that has bitten the reference-scan
    /// code before).
    #[must_use]
    pub const fn needs_reference_corpus(&self) -> bool {
        matches!(
            self,
            Self::DeleteUnusedConvertedNamedStyles | Self::RenameConvertedNamedStyles
        )
    }
}

/// Original XML streams available to a repair, keyed by package part name.
/// This keeps support for new declared parts out of the positional API.
#[derive(Debug, Default)]
pub struct OriginalXmlParts<'a> {
    parts: BTreeMap<&'a str, &'a [u8]>,
}

impl<'a> OriginalXmlParts<'a> {
    #[must_use]
    pub fn new(parts: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Self {
        Self {
            parts: parts.into_iter().collect(),
        }
    }

    pub fn insert(&mut self, name: &'a str, bytes: &'a [u8]) {
        self.parts.insert(name, bytes);
    }

    pub fn require(&self, name: &str) -> Result<&'a [u8]> {
        self.parts.get(name).copied().ok_or_else(|| {
            PackageError::new(Diagnostic::error("REPAIR_PRECONDITION_UNSUPPORTED").part(name))
        })
    }
}

/// The result of running one repair operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairExecution {
    /// The parts actually rewritten (this can include **undeclared** ones —
    /// which is exactly what `G-1` is there to catch).
    pub rewritten: Vec<(String, Vec<u8>)>,
    pub declared_parts: Vec<String>,
    pub metric: RepairMetric,
    /// The rename operation's (old name -> new name) pairs, keyed by
    /// declaration-site key.
    ///
    /// **Always empty for every other operation.**
    pub renamed: Vec<RenamedStyle>,
}

/// Record of one rename. `site` is the declaration-site key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenamedStyle {
    pub site: String,
    pub old_name: String,
    pub new_name: String,
}

fn repair_error(code: &str) -> PackageError {
    PackageError::new(Diagnostic::error(code))
}

/// `diagnostics[].cause` must carry the **specific boundary** that failed.
fn repair_error_with_detail(code: &str, detail: impl Into<String>) -> PackageError {
    PackageError::new(Diagnostic::error(code).detail(detail.into()))
}

fn parse(bytes: &[u8], control: &ExecutionControl) -> Result<(Xot, Node)> {
    preflight_xml(bytes, control)?;
    let text = std::str::from_utf8(bytes).map_err(|_| repair_error("XML_ENCODING_UNSUPPORTED"))?;
    let mut xot = Xot::new();
    let document = xot
        .parse(text)
        .map_err(|_| repair_error("XML_TREE_PARSE_FAILED"))?;
    Ok((xot, document))
}

fn serialize(xot: &Xot, document: Node, control: &ExecutionControl) -> Result<Vec<u8>> {
    let output = crate::xml::serialize_tree_to_string(xot, document)
        .map_err(|_| repair_error("XML_SERIALIZE_FAILED"))?;
    preflight_xml(output.as_bytes(), control)?;
    Ok(output.into_bytes())
}

fn is_element(xot: &Xot, node: Node, namespace: &str, local: &str) -> bool {
    xot.element(node).is_some_and(|element| {
        let (actual_local, actual_namespace) = xot.name_ns_str(element.name());
        actual_local == local && actual_namespace == namespace
    })
}

fn attribute<'a>(xot: &'a Xot, node: Node, namespace: &str, local: &str) -> Option<&'a str> {
    xot.attributes(node).iter().find_map(|(name, value)| {
        let (actual_local, actual_namespace) = xot.name_ns_str(name);
        (actual_local == local && actual_namespace == namespace).then_some(value.as_str())
    })
}

const WORD_COMPAT_ITEMS: [&str; 2] = ["AdjustTableLineHeightsToGridHeight", "AddExternalLeading"];

fn parse_settings(bytes: &[u8], control: &ExecutionControl) -> Result<(Xot, Node)> {
    preflight_xml_for_part(bytes, "settings.xml", control)?;
    let text = std::str::from_utf8(bytes).map_err(|_| {
        PackageError::new(Diagnostic::error("XML_ENCODING_UNSUPPORTED").part("settings.xml"))
    })?;
    let mut xot = Xot::new();
    let document = xot.parse(text).map_err(|_| {
        PackageError::new(Diagnostic::error("XML_TREE_PARSE_FAILED").part("settings.xml"))
    })?;
    Ok((xot, document))
}

fn serialize_settings(xot: &Xot, document: Node, control: &ExecutionControl) -> Result<Vec<u8>> {
    let output = crate::xml::serialize_tree_to_string(xot, document)
        .map_err(|_| repair_error("XML_SERIALIZE_FAILED"))?;
    preflight_xml_for_part(output.as_bytes(), "settings.xml", control)?;
    Ok(output.into_bytes())
}

fn settings_root(xot: &Xot, document: Node) -> Result<Node> {
    let root = xot
        .document_element(document)
        .map_err(|_| repair_error("REPAIR_PRECONDITION_UNSUPPORTED"))?;
    if !is_element(xot, root, OFFICE_NAMESPACE, "document-settings") {
        return Err(repair_error("REPAIR_PRECONDITION_UNSUPPORTED"));
    }
    Ok(root)
}

fn check_settings_applicability(xot: &Xot, document: Node) -> Result<Node> {
    let root = settings_root(xot, document)?;
    let ooo_is_bound = xot
        .namespaces(root)
        .iter()
        .any(|(prefix, _)| xot.prefix_str(prefix) == "ooo");
    let has_config_item = xot
        .descendants(document)
        .any(|node| is_element(xot, node, CONFIG_NAMESPACE, "config-item"));
    if ooo_is_bound || has_config_item {
        return Err(repair_error("REPAIR_PRECONDITION_UNSUPPORTED"));
    }
    Ok(root)
}

fn configuration_item_set(xot: &Xot, root: Node) -> Option<Node> {
    xot.children(root)
        .find(|node| is_element(xot, *node, OFFICE_NAMESPACE, "settings"))
        .and_then(|settings| {
            xot.children(settings).find(|node| {
                is_element(xot, *node, CONFIG_NAMESPACE, "config-item-set")
                    && attribute(xot, *node, CONFIG_NAMESPACE, "name")
                        == Some("ooo:configuration-settings")
            })
        })
}

fn missing_word_compat_items(xot: &Xot, document: Node) -> Result<u64> {
    let root = settings_root(xot, document)?;
    let item_set = configuration_item_set(xot, root);
    Ok(WORD_COMPAT_ITEMS
        .iter()
        .filter(|expected| {
            item_set.is_none_or(|set| {
                !xot.children(set).any(|node| {
                    is_element(xot, node, CONFIG_NAMESPACE, "config-item")
                        && attribute(xot, node, CONFIG_NAMESPACE, "name") == Some(**expected)
                })
            })
        })
        .count() as u64)
}

fn measure_document_settings(
    bytes: &[u8],
    source_side: bool,
    control: &ExecutionControl,
) -> Result<u64> {
    let (xot, document) = parse_settings(bytes, control)?;
    if source_side {
        check_settings_applicability(&xot, document)?;
    }
    missing_word_compat_items(&xot, document)
}

fn set_attribute(xot: &mut Xot, node: Node, namespace: xot::NamespaceId, local: &str, value: &str) {
    let name = xot.add_name_ns(local, namespace);
    xot.attributes_mut(node).insert(name, value.to_owned());
}

fn rewrite_document_settings(bytes: &[u8], control: &ExecutionControl) -> Result<Vec<u8>> {
    let (mut xot, document) = parse_settings(bytes, control)?;
    let root = check_settings_applicability(&xot, document)?;

    let ooo_prefix = xot.add_prefix("ooo");
    let ooo_namespace = xot.add_namespace(OOO_NAMESPACE);
    xot.set_namespace(root, ooo_prefix, ooo_namespace);

    let config_namespace = xot.add_namespace(CONFIG_NAMESPACE);
    let config_binding_is_exact = xot.namespaces(root).iter().any(|(prefix, namespace)| {
        xot.prefix_str(prefix) == "config" && xot.namespace_str(*namespace) == CONFIG_NAMESPACE
    });
    if !config_binding_is_exact {
        let config_prefix = xot.add_prefix("config");
        xot.set_namespace(root, config_prefix, config_namespace);
    }

    let existing_settings = xot
        .children(root)
        .find(|node| is_element(&xot, *node, OFFICE_NAMESPACE, "settings"));
    let settings = match existing_settings {
        Some(node) => node,
        None => {
            let namespace = xot.add_namespace(OFFICE_NAMESPACE);
            let name = xot.add_name_ns("settings", namespace);
            let node = xot.new_element(name);
            xot.append(root, node)
                .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
            node
        }
    };

    let item_set_name = xot.add_name_ns("config-item-set", config_namespace);
    let item_set = xot.new_element(item_set_name);
    set_attribute(
        &mut xot,
        item_set,
        config_namespace,
        "name",
        "ooo:configuration-settings",
    );
    xot.append(settings, item_set)
        .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;

    for item_name in WORD_COMPAT_ITEMS {
        let name = xot.add_name_ns("config-item", config_namespace);
        let item = xot.new_element(name);
        set_attribute(&mut xot, item, config_namespace, "name", item_name);
        set_attribute(&mut xot, item, config_namespace, "type", "boolean");
        let value = xot.new_text("false");
        xot.append(item, value)
            .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
        xot.append(item_set, item)
            .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
    }

    serialize_settings(&xot, document, control)
}

/// The flag LibreOffice sets on DOC/DOCX import that scales the height of
/// fonts declaring a CJK code page.
const WORD_GRID_METRICS_ITEM: &str = "MsWordCompGridMetrics";
/// The flag that adds the font's external leading to every line.
const EXTERNAL_LEADING_ITEM: &str = "AddExternalLeading";

/// Whether `node` is a `config:config-item-set` that LibreOffice reads as its
/// compatibility settings. Its `config:name` is a QName: the local name must
/// be `configuration-settings` and the prefix must be bound, in scope at this
/// element, to the OpenOffice namespace. LibreOffice ignores a set whose
/// prefix does not resolve, together with every item in it.
fn is_honoured_configuration_settings(xot: &Xot, node: Node) -> bool {
    if !is_element(xot, node, CONFIG_NAMESPACE, "config-item-set") {
        return false;
    }
    let Some((prefix, local)) =
        attribute(xot, node, CONFIG_NAMESPACE, "name").and_then(|name| name.split_once(':'))
    else {
        return false;
    };
    local == "configuration-settings"
        && xot
            .prefix(prefix)
            .and_then(|prefix| xot.namespace_for_prefix(node, prefix))
            .is_some_and(|namespace| xot.namespace_str(namespace) == OOO_NAMESPACE)
}

/// The honoured configuration set, if there is one. More than one is refused:
/// which of them LibreOffice would apply is not something this operation
/// should guess.
fn honoured_configuration_settings(xot: &Xot, document: Node) -> Result<Option<Node>> {
    let root = settings_root(xot, document)?;
    let sets: Vec<Node> = xot
        .children(root)
        .filter(|node| is_element(xot, *node, OFFICE_NAMESPACE, "settings"))
        .flat_map(|settings| xot.children(settings))
        .filter(|node| is_honoured_configuration_settings(xot, *node))
        .collect();
    match sets.as_slice() {
        [] => Ok(None),
        [set] => Ok(Some(*set)),
        _ => Err(repair_error_with_detail(
            "REPAIR_PRECONDITION_UNSUPPORTED",
            "settings.xml has more than one honoured configuration-settings set",
        )),
    }
}

fn config_items_named(xot: &Xot, set: Node, name: &str) -> Vec<Node> {
    xot.children(set)
        .filter(|node| {
            is_element(xot, *node, CONFIG_NAMESPACE, "config-item")
                && attribute(xot, *node, CONFIG_NAMESPACE, "name") == Some(name)
        })
        .collect()
}

/// A boolean item of the honoured set: `None` when absent. A repeated item, a
/// type other than `boolean`, content other than text, or a value other than
/// `true`/`false` is refused rather than interpreted.
fn boolean_config_item(xot: &Xot, set: Node, name: &str) -> Result<Option<(Node, bool)>> {
    let refuse = || {
        repair_error_with_detail(
            "REPAIR_PRECONDITION_UNSUPPORTED",
            format!("settings.xml item {name} is not a single boolean item"),
        )
    };
    match config_items_named(xot, set, name).as_slice() {
        [] => Ok(None),
        [item] => {
            if attribute(xot, *item, CONFIG_NAMESPACE, "type") != Some("boolean")
                || !xot.children(*item).all(|node| xot.text(node).is_some())
            {
                return Err(refuse());
            }
            let value: String = xot
                .children(*item)
                .filter_map(|node| xot.text(node).map(|text| text.get().to_owned()))
                .collect();
            match value.as_str() {
                "true" => Ok(Some((*item, true))),
                "false" => Ok(Some((*item, false))),
                _ => Err(refuse()),
            }
        }
        _ => Err(refuse()),
    }
}

/// The items this operation reads, from the honoured set.
struct GridMetricsSettings {
    set: Node,
    grid_metrics: Option<(Node, bool)>,
    external_leading: Option<(Node, bool)>,
}

fn grid_metrics_settings(xot: &Xot, document: Node) -> Result<Option<GridMetricsSettings>> {
    let Some(set) = honoured_configuration_settings(xot, document)? else {
        return Ok(None);
    };
    Ok(Some(GridMetricsSettings {
        set,
        grid_metrics: boolean_config_item(xot, set, WORD_GRID_METRICS_ITEM)?,
        external_leading: boolean_config_item(xot, set, EXTERNAL_LEADING_ITEM)?,
    }))
}

/// 1 when the honoured set turns `MsWordCompGridMetrics` on and does not say
/// `AddExternalLeading=false`, otherwise 0.
///
/// An absent `AddExternalLeading` counts: LibreOffice's ODT import reads a
/// missing item as false, but the output is not made to depend on that
/// unwritten rule, so the operation writes the item explicitly.
fn external_leading_under_word_grid_metrics(xot: &Xot, document: Node) -> Result<u64> {
    Ok(match grid_metrics_settings(xot, document)? {
        Some(GridMetricsSettings {
            grid_metrics: Some((_, true)),
            external_leading: None | Some((_, true)),
            ..
        }) => 1,
        _ => 0,
    })
}

fn measure_external_leading(bytes: &[u8], control: &ExecutionControl) -> Result<u64> {
    let (xot, document) = parse_settings(bytes, control)?;
    external_leading_under_word_grid_metrics(&xot, document)
}

fn rewrite_external_leading(bytes: &[u8], control: &ExecutionControl) -> Result<Vec<u8>> {
    let (mut xot, document) = parse_settings(bytes, control)?;
    if external_leading_under_word_grid_metrics(&xot, document)? == 1 {
        let settings = grid_metrics_settings(&xot, document)?
            .ok_or_else(|| repair_error("REPAIR_PRECONDITION_UNSUPPORTED"))?;
        match settings.external_leading {
            Some((item, _)) => {
                let children: Vec<Node> = xot.children(item).collect();
                for child in children {
                    xot.remove(child)
                        .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
                }
                let value = xot.new_text("false");
                xot.append(item, value)
                    .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
            }
            None => {
                let config_namespace = xot.add_namespace(CONFIG_NAMESPACE);
                let name = xot.add_name_ns("config-item", config_namespace);
                let item = xot.new_element(name);
                set_attribute(
                    &mut xot,
                    item,
                    config_namespace,
                    "name",
                    EXTERNAL_LEADING_ITEM,
                );
                set_attribute(&mut xot, item, config_namespace, "type", "boolean");
                let value = xot.new_text("false");
                xot.append(item, value)
                    .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
                xot.append(settings.set, item)
                    .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
            }
        }
    }
    serialize_settings(&xot, document, control)
}

/// `settings.xml` serialized with every `AddExternalLeading` item of the
/// honoured set removed: two documents that are equal under this differ at
/// most in that item.
fn settings_without_external_leading(bytes: &[u8], control: &ExecutionControl) -> Result<String> {
    let (mut xot, document) = parse_settings(bytes, control)?;
    if let Some(set) = honoured_configuration_settings(&xot, document)? {
        for item in config_items_named(&xot, set, EXTERNAL_LEADING_ITEM) {
            xot.remove(item)
                .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
        }
    }
    crate::xml::serialize_tree_to_string(&xot, document)
        .map_err(|_| repair_error("XML_SERIALIZE_FAILED"))
}

/// Postconditions, recomputed from the source rather than trusted from the
/// execution:
///
/// 1. only `settings.xml` is rewritten and the metric ends at 0;
/// 2. `before` is the metric of the source;
/// 3. a source with nothing to repair comes back unchanged;
/// 4. otherwise the output differs from the source in the
///    `AddExternalLeading` item only, and that item is a single boolean
///    `false` next to an unchanged `MsWordCompGridMetrics=true`.
fn verify_external_leading_postconditions(
    operation: &RepairOperation,
    original: &[u8],
    execution: &RepairExecution,
    control: &ExecutionControl,
) -> Result<()> {
    let failed = || repair_error("REPAIR_POSTCONDITION_FAILED");
    let rewritten = execution
        .rewritten
        .iter()
        .find(|(name, _)| name == "settings.xml")
        .map(|(_, bytes)| bytes.as_slice())
        .ok_or_else(|| repair_error("REPAIR_POSTCONDITION_INPUT_MISSING"))?;
    if execution.rewritten.len() != 1
        || execution.metric.name != operation.metric_name()
        || execution.metric.direction != MetricDirection::Decreasing
        || execution.metric.after != 0
    {
        return Err(failed());
    }
    let source_metric = measure_external_leading(original, control)?;
    if execution.metric.before != source_metric {
        return Err(failed());
    }
    if source_metric == 0 {
        let (source_xot, source_document) = parse_settings(original, control)?;
        let (xot, document) = parse_settings(rewritten, control).map_err(|_| failed())?;
        let unchanged = crate::xml::serialize_tree_to_string(&source_xot, source_document)
            .map_err(|_| repair_error("XML_SERIALIZE_FAILED"))?
            == crate::xml::serialize_tree_to_string(&xot, document).map_err(|_| failed())?;
        return if unchanged { Ok(()) } else { Err(failed()) };
    }
    let (xot, document) = parse_settings(rewritten, control).map_err(|_| failed())?;
    let written = grid_metrics_settings(&xot, document).map_err(|_| failed())?;
    let flag_kept_and_leading_off = matches!(
        written,
        Some(GridMetricsSettings {
            grid_metrics: Some((_, true)),
            external_leading: Some((_, false)),
            ..
        })
    );
    if !flag_kept_and_leading_off
        || settings_without_external_leading(original, control)?
            != settings_without_external_leading(rewritten, control).map_err(|_| failed())?
    {
        return Err(failed());
    }
    Ok(())
}

fn odf_decimal(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let mut pieces = digits.split('.');
    let whole = pieces.next().unwrap_or("");
    let fraction = pieces.next();
    if pieces.next().is_some() || !whole.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    match fraction {
        Some(value) => !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()),
        None => !whole.is_empty(),
    }
}

fn length_in_points(value: &str) -> Option<f64> {
    let unit_start = value.len().checked_sub(2)?;
    if !value.is_char_boundary(unit_start) {
        return None;
    }
    let (magnitude, unit) = value.split_at(unit_start);
    let factor = match unit {
        "pt" => 1.0,
        "pc" => 12.0,
        "in" => 72.0,
        "cm" => 72.0 / 2.54,
        "mm" => 72.0 / 25.4,
        _ => return None,
    };
    if !odf_decimal(magnitude) {
        return None;
    }
    let number: f64 = magnitude.parse().ok()?;
    let points = number * factor;
    points.is_finite().then_some(points)
}

fn grid_lines(value: &str) -> Option<i64> {
    value.trim().parse().ok()
}

fn enclosing_page_layout(xot: &Xot, node: Node) -> Option<Node> {
    xot.ancestors(node)
        .find(|ancestor| is_element(xot, *ancestor, STYLE_NAMESPACE, "page-layout"))
}

#[derive(Debug, Clone)]
struct GridCandidate {
    node: Node,
    base_height: String,
}

fn execution_grid_pitch(xot: &Xot, node: Node, page_height: f64, lines: i64) -> f64 {
    let mut area = page_height;
    for margin in ["margin-top", "margin-bottom"] {
        area -= attribute(xot, node, FO_NAMESPACE, margin)
            .and_then(length_in_points)
            .unwrap_or(0.0);
    }
    if let Some(layout) = enclosing_page_layout(xot, node) {
        for properties in xot.descendants(layout) {
            if is_element(xot, properties, STYLE_NAMESPACE, "header-footer-properties") {
                let minimum = attribute(xot, properties, FO_NAMESPACE, "min-height")
                    .and_then(length_in_points)
                    .unwrap_or(0.0);
                area -= minimum.max(0.0);
            }
        }
    }
    area / lines as f64
}

fn grid_candidates(xot: &Xot, document: Node) -> Result<Vec<GridCandidate>> {
    let mut candidates = Vec::new();
    for node in xot.descendants(document) {
        if !is_element(xot, node, STYLE_NAMESPACE, "page-layout-properties") {
            continue;
        }
        let Some(mode) = attribute(xot, node, STYLE_NAMESPACE, "layout-grid-mode") else {
            continue;
        };
        if !matches!(mode, "line" | "both") {
            continue;
        }
        let Some(lines) = attribute(xot, node, STYLE_NAMESPACE, "layout-grid-lines")
            .and_then(grid_lines)
            .filter(|lines| *lines > 0)
        else {
            continue;
        };
        if attribute(xot, node, STYLE_NAMESPACE, "layout-grid-base-height").is_some()
            || attribute(xot, node, STYLE_NAMESPACE, "layout-grid-ruby-height").is_some()
        {
            continue;
        }
        let Some(page_height) = attribute(xot, node, FO_NAMESPACE, "page-height")
            .and_then(length_in_points)
            .filter(|height| *height > 0.0)
        else {
            return Err(repair_error_with_detail(
                "REPAIR_PRECONDITION_UNSUPPORTED",
                "style:page-layout-properties@fo:page-height",
            ));
        };
        let pitch = execution_grid_pitch(xot, node, page_height, lines);
        if pitch.partial_cmp(&0.0) != Some(std::cmp::Ordering::Greater) {
            return Err(repair_error_with_detail(
                "REPAIR_PRECONDITION_UNSUPPORTED",
                "style:page-layout-properties@style:layout-grid-base-height",
            ));
        }
        candidates.push(GridCandidate {
            node,
            base_height: format!("{pitch:.2}pt"),
        });
    }
    Ok(candidates)
}

fn measure_layout_grid(styles_xml: &[u8], control: &ExecutionControl) -> Result<u64> {
    let (xot, document) = parse(styles_xml, control)?;
    Ok(grid_candidates(&xot, document)?.len() as u64)
}

fn rewrite_layout_grid(styles_xml: &[u8], control: &ExecutionControl) -> Result<Vec<u8>> {
    let (mut xot, document) = parse(styles_xml, control)?;
    let candidates = grid_candidates(&xot, document)?;
    let namespace = xot.add_namespace(STYLE_NAMESPACE);
    for candidate in candidates {
        set_attribute(
            &mut xot,
            candidate.node,
            namespace,
            "layout-grid-base-height",
            &candidate.base_height,
        );
        set_attribute(
            &mut xot,
            candidate.node,
            namespace,
            "layout-grid-ruby-height",
            "0pt",
        );
    }
    serialize(&xot, document, control)
}

// This deliberately does not call the execution-side pitch function. A
// single arithmetic defect must not change both the writer and its checker.
fn independently_recomputed_base_height(xot: &Xot, node: Node) -> Option<String> {
    let page_height = attribute(xot, node, FO_NAMESPACE, "page-height")
        .and_then(length_in_points)
        .filter(|height| *height > 0.0)?;
    let lines = attribute(xot, node, STYLE_NAMESPACE, "layout-grid-lines")
        .and_then(grid_lines)
        .filter(|lines| *lines > 0)?;
    let mut usable = page_height;
    usable -= attribute(xot, node, FO_NAMESPACE, "margin-top")
        .and_then(length_in_points)
        .unwrap_or(0.0);
    usable -= attribute(xot, node, FO_NAMESPACE, "margin-bottom")
        .and_then(length_in_points)
        .unwrap_or(0.0);
    for properties in enclosing_page_layout(xot, node)
        .into_iter()
        .flat_map(|layout| xot.descendants(layout))
    {
        if is_element(xot, properties, STYLE_NAMESPACE, "header-footer-properties") {
            let declared = attribute(xot, properties, FO_NAMESPACE, "min-height")
                .and_then(length_in_points)
                .unwrap_or(0.0);
            usable -= if declared > 0.0 { declared } else { 0.0 };
        }
    }
    let pitch = usable / lines as f64;
    (pitch > 0.0).then(|| format!("{pitch:.2}pt"))
}

fn verify_layout_grid_output(
    original_styles: &[u8],
    rewritten_styles: &[u8],
    control: &ExecutionControl,
) -> Result<()> {
    let (original_xot, original_document) = parse(original_styles, control)?;
    let (mut output_xot, output_document) = parse(rewritten_styles, control)?;
    let candidates = grid_candidates(&original_xot, original_document)?;
    let original_nodes: Vec<Node> = original_xot.descendants(original_document).collect();
    let output_nodes: Vec<Node> = output_xot.descendants(output_document).collect();
    if original_nodes.len() != output_nodes.len() {
        return Err(repair_error("REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"));
    }
    let touched: BTreeSet<usize> = candidates
        .iter()
        .map(|candidate| {
            original_nodes
                .iter()
                .position(|node| *node == candidate.node)
                .ok_or_else(|| repair_error("REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"))
        })
        .collect::<Result<_>>()?;

    for &index in &touched {
        let node = output_nodes[index];
        let expected = independently_recomputed_base_height(&output_xot, node)
            .ok_or_else(|| repair_error("REPAIR_POSTCONDITION_FAILED"))?;
        if attribute(
            &output_xot,
            node,
            STYLE_NAMESPACE,
            "layout-grid-base-height",
        ) != Some(expected.as_str())
            || attribute(
                &output_xot,
                node,
                STYLE_NAMESPACE,
                "layout-grid-ruby-height",
            ) != Some("0pt")
        {
            return Err(repair_error("REPAIR_POSTCONDITION_FAILED"));
        }
    }

    for (before, after) in original_nodes.iter().zip(&output_nodes) {
        if attribute(&original_xot, *before, STYLE_NAMESPACE, "layout-grid-mode")
            != attribute(&output_xot, *after, STYLE_NAMESPACE, "layout-grid-mode")
        {
            return Err(repair_error("REPAIR_POSTCONDITION_GRID_MODE_MODIFIED"));
        }
    }

    let namespace = output_xot.add_namespace(STYLE_NAMESPACE);
    let base_height = output_xot.add_name_ns("layout-grid-base-height", namespace);
    let ruby_height = output_xot.add_name_ns("layout-grid-ruby-height", namespace);
    for &index in &touched {
        let node = output_nodes[index];
        output_xot.attributes_mut(node).remove(base_height);
        output_xot.attributes_mut(node).remove(ruby_height);
    }
    if !trees_equal(
        &original_xot,
        original_document,
        &output_xot,
        output_document,
        control,
    )? {
        return Err(repair_error("REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"));
    }
    Ok(())
}

/// `style:style` nodes directly under `office:automatic-styles` with
/// family=paragraph that have no `text:p` / `text:h` users.
fn unused_paragraph_styles(xot: &Xot, document: Node) -> Vec<Node> {
    let mut used: BTreeSet<&str> = BTreeSet::new();
    for node in xot.descendants(document) {
        if (is_element(xot, node, TEXT_NAMESPACE, "p")
            || is_element(xot, node, TEXT_NAMESPACE, "h"))
            && let Some(name) = attribute(xot, node, TEXT_NAMESPACE, "style-name")
        {
            used.insert(name);
        }
    }

    let Some(automatic) = xot
        .descendants(document)
        .find(|node| is_element(xot, *node, OFFICE_NAMESPACE, "automatic-styles"))
    else {
        return Vec::new();
    };

    xot.children(automatic)
        .filter(|child| {
            is_element(xot, *child, STYLE_NAMESPACE, "style")
                && attribute(xot, *child, STYLE_NAMESPACE, "family") == Some("paragraph")
                && attribute(xot, *child, STYLE_NAMESPACE, "name")
                    .is_some_and(|name| !used.contains(name))
        })
        .collect()
}

/// Conservative reference scan.
///
/// Any attribute on any element in `content.xml` whose value, once split on
/// whitespace, has any token equal to a style name counts as a reference to
/// that style, with exactly two exceptions: a `style:style` element's own
/// `style:name` (a declaration), and a `table:table` element's own
/// `table:name` (the table's identity, see below).
///
/// Tokenizing matters for list-valued reference attributes — ODF's
/// `styleNameRefs` is an `rng:list`, so the whole value of
/// `text:class-names="Standard P42"` is not equal to `P42`. Tokenizing is
/// strictly more conservative: whole-value equality is just the special
/// case of a single token.
///
/// The scan is family-blind, so the `table:name` exception applies to every
/// family the deletion accepts: a paragraph style that shares its name with
/// a table, and that nothing else names, is deletable.
fn referenced_tokens(xot: &Xot, document: Node) -> BTreeSet<&str> {
    let mut referenced: BTreeSet<&str> = BTreeSet::new();
    for node in xot.descendants(document) {
        let is_style = is_element(xot, node, STYLE_NAMESPACE, "style");
        let is_table = is_element(xot, node, TABLE_NAMESPACE, "table");
        for (name, value) in xot.attributes(node).iter() {
            let (local, namespace) = xot.name_ns_str(name);
            if is_style && local == "name" && namespace == STYLE_NAMESPACE {
                continue; // the style's own declaration, not a reference
            }
            // A table's own name is not a style reference. The ODF schema
            // types `table:table/@table:name` as a plain `string`, not as a
            // style-name reference, and the reference classification lists
            // it as `NotAReference`. Generators routinely name a table after
            // its automatic `table` style, so counting the name would keep
            // every such style alive after convergence moved its users away.
            // Only the OASIS `table:table` element: `table:name` anywhere
            // else, including `loext:table`, still counts.
            if is_table && local == "name" && namespace == TABLE_NAMESPACE {
                continue;
            }
            for token in value.split_whitespace() {
                referenced.insert(token);
            }
        }
    }
    referenced
}

/// The `documentFamily: text` fence, checked against the **source**
/// document.
///
/// The registry pins a constant on the request, not a property of the
/// source. Trusting the request alone would let the caller declare its own
/// acceptance surface, so the source itself must also be checked, using the
/// same criterion as the existing `delete` operations: `content.xml` must
/// contain `office:text`.
fn check_text_document_family(content_xml: &[u8], control: &ExecutionControl) -> Result<()> {
    let (xot, document) = parse(content_xml, control)?;
    check_text_body(&xot, document)
}

/// The document-family test: **position, cardinality, and a complete set of
/// family names**.
///
/// All three conditions must hold for a document to be accepted:
/// 1. The root element is `office:document-content`.
/// 2. It has exactly one `office:body` among its **direct children**.
/// 3. That body has **exactly one** family element among its direct
///    children, and the operation explicitly accepts that family.
///
/// The structural check is shared, but each call site supplies its own
/// accepted-family set. That keeps text-only operations narrow while the
/// two automatic-style repairs also accept presentations.
///
/// An earlier version had three bugs, recorded here so they are not
/// reintroduced:
/// - It found the body with `descendants`, which accepts both a **foreign
///   root element** and a **body nested inside a foreign wrapper layer**.
///   The earlier comment justified this by claiming "there might be a
///   wrapper layer below the document element" — that justification does
///   not hold: in every ODF 1.2/1.3/1.4 schema, `office:document-content`
///   refers directly to `office-body`, with nothing in between.
/// - The family list covered only four families and was missing `chart`,
///   `image`, and `database`, so `<office:chart/><office:text/>` was
///   miscounted as "exactly one" and accepted. **An incomplete list breaks
///   the cardinality check itself.**
const DOCUMENT_FAMILIES: [&str; 7] = [
    "text",
    "spreadsheet",
    "presentation",
    "drawing",
    "chart",
    "image",
    "database",
];

fn check_text_body(xot: &Xot, document: Node) -> Result<()> {
    check_document_body(xot, document, &["text"])
}

fn check_text_or_presentation_body(xot: &Xot, document: Node) -> Result<()> {
    check_document_body(xot, document, &["text", "presentation"])
}

fn check_document_body(xot: &Xot, document: Node, accepted: &[&str]) -> Result<()> {
    // (1) The root element. `document` is the document node; its only
    // element child is the root.
    let root = xot
        .children(document)
        .find(|node| xot.element(*node).is_some())
        .ok_or_else(|| {
            repair_error_with_detail("REPAIR_DOCUMENT_FAMILY_UNSUPPORTED", "no root element")
        })?;
    if !is_element(xot, root, OFFICE_NAMESPACE, "document-content") {
        return Err(repair_error_with_detail(
            "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED",
            "the root element is not office:document-content",
        ));
    }

    // (2) The root has exactly one `office:body` among its **direct**
    // children.
    let bodies: Vec<Node> = xot
        .children(root)
        .filter(|node| is_element(xot, *node, OFFICE_NAMESPACE, "body"))
        .collect();
    let [body] = bodies[..] else {
        return Err(repair_error_with_detail(
            "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED",
            format!(
                "expected exactly one office:body as a child of the root, found {}",
                bodies.len()
            ),
        ));
    };

    // (3) The body has exactly one family element among its direct
    // children, and it is `office:text`.
    let families: Vec<&str> = xot
        .children(body)
        .filter_map(|child| {
            DOCUMENT_FAMILIES
                .iter()
                .find(|name| is_element(xot, child, OFFICE_NAMESPACE, name))
                .copied()
        })
        .collect();
    match families[..] {
        [only] if accepted.contains(&only) => Ok(()),
        [] => Err(repair_error_with_detail(
            "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED",
            "office:body has no document-family child",
        )),
        [only] => Err(repair_error_with_detail(
            "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED",
            format!("document family office:{only} is not accepted by this operation"),
        )),
        ref many => Err(repair_error_with_detail(
            "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED",
            format!(
                "office:body has {} family children, expected exactly one",
                many.len()
            ),
        )),
    }
}

/// Sidebar-visible fingerprints left behind by a document-conversion tool.
///
/// **Only three patterns are covered here.** Four other patterns
/// (`LFO<n>`, `TableCell<n>`, `TableRow<n>`, `TableColumn<n>`) were found,
/// in practice, to land exclusively in `office:automatic-styles`, which is
/// not visible in the sidebar and so is out of scope for this operation;
/// covering them is a separate, later piece of work.
fn matches_converted_fingerprint(name: &str) -> bool {
    name.starts_with("WW_") || name.starts_with("WW8Num") || name == "List_20_Paragraph"
}

/// Named styles that sit directly under `office:styles` and match the
/// fingerprint.
///
/// **The element domain is `style:style` and `text:list-style`** — both are
/// visible in the sidebar (the latter on the "List Styles" page). In
/// practice, `WW8Num`-fingerprinted styles show up as both element kinds,
/// split across the corpus.
///
/// **Only direct children are considered, not a recursive search**: a
/// `style:style` nested inside some other style's definition subtree is not
/// a sidebar entry, and deleting it is a different concern.
fn converted_named_style_candidates(xot: &Xot, styles_document: Node) -> Vec<(Node, String)> {
    let Some(container) = xot
        .descendants(styles_document)
        .find(|node| is_element(xot, *node, OFFICE_NAMESPACE, "styles"))
    else {
        return Vec::new();
    };
    xot.children(container)
        .filter_map(|child| {
            let named = is_element(xot, child, STYLE_NAMESPACE, "style")
                || is_element(xot, child, TEXT_NAMESPACE, "list-style");
            if !named {
                return None;
            }
            let name = attribute(xot, child, STYLE_NAMESPACE, "name")?;
            matches_converted_fingerprint(name).then(|| (child, name.to_owned()))
        })
        .collect()
}

/// Conservative reference scan across **one** already-parsed document.
///
/// Uses the same rule as elsewhere in this module — any attribute on any
/// element, split on whitespace, and any resulting token counts as a
/// reference — but the exclusion set is now **caller-supplied nodes**,
/// because a candidate here may be a `text:list-style` rather than a
/// `style:style`, and the exclusion this module uses elsewhere (a
/// `style:style` element's own `style:name`) does not cover that case.
///
/// **Deliberately does not use the narrower rule of matching attributes
/// whose local name ends in `style-name`**: that narrower rule finds fewer
/// references, which risks under-counting and deleting a style that is
/// still in use. The conservative scan can only delete too little, never
/// too much. On this corpus the two rules differ by 978 style names.
fn conservative_tokens(
    xot: &Xot,
    document: Node,
    exclude_declarations: &[Node],
) -> BTreeSet<String> {
    let mut referenced: BTreeSet<String> = BTreeSet::new();
    for node in xot.descendants(document) {
        let excluded_node = exclude_declarations.contains(&node);
        for (name, value) in xot.attributes(node).iter() {
            if excluded_node {
                let (local, namespace) = xot.name_ns_str(name);
                if local == "name" && namespace == STYLE_NAMESPACE {
                    continue; // the candidate's own declaration, not a reference
                }
            }
            for token in value.split_whitespace() {
                referenced.insert(token.to_owned());
            }
        }
    }
    referenced
}

/// Handles a parse failure for a part declared as XML: **resource and
/// control conditions pass through unchanged; everything else is
/// relabeled as `REPAIR_XML_PART_UNREADABLE`**.
///
/// An earlier version relabeled **every** error coming out of `parse()`,
/// which caused two problems:
///
/// - The same deep-nesting error (`XML_LIMIT_DEPTH`) would come out with
///   category `resource` for `content.xml` but category `operation` for a
///   declared-XML extra part — an inconsistency that has no defensible
///   reading, yet reproduced itself here.
/// - A `DEADLINE_EXCEEDED` raised by the budget check inside preflight
///   parsing got overwritten with the message "the parser rejected it" —
///   which is false: the parser never rejected the document, the time
///   budget simply ran out. Rerunning the same document with a larger
///   budget flips the verdict, and `CANCELLED`'s `retryable: true` gets
///   turned into `false` in the process. Meanwhile the budget check at the
///   top of the calling loop was always passed through unchanged — so the
///   very same underlying condition got a different public error code
///   depending on when it fired.
///
/// The fix is to use a single shared classifier for "is this a resource or
/// control condition" instead of writing a second, ad hoc one here. When a
/// condition passes through unchanged, the part name still needs to be
/// filled in: the lower-level limit check hardcodes `part("content.xml")`,
/// which is wrong for an extra part.
fn declared_xml_parse_failure(name: &str, error: PackageError) -> PackageError {
    if classify_resource_code(error.diagnostic().code.as_str()).is_some() {
        let mut diagnostic = error.diagnostic().clone();
        diagnostic.part = Some(name.to_owned());
        return PackageError::new(diagnostic);
    }
    repair_error_with_detail(
        "REPAIR_XML_PART_UNREADABLE",
        format!(
            "{name}: declared an XML media type but the parser rejected it ({})",
            error.diagnostic().code
        ),
    )
}

/// Handles a part that was NOT declared as XML (the "best-effort" arm):
/// **failures caused by document content are swallowed; failures caused by
/// the runtime (cancellation, deadline) propagate unchanged**.
///
/// Pulled out into its own named function so it can be exercised directly,
/// including with a control whose time budget is already exhausted partway
/// through parsing — a scenario that is otherwise timing-dependent and hard
/// to construct reliably (a pre-cancelled control fails earlier, inside
/// `parse(content_xml)`, before this function is even reached).
///
/// Two arms:
/// 1. A cancellation or timeout is a **control** condition, not a statement
///    about the document, so it always propagates unchanged — but only the
///    cancellation/timeout variants, not the resource-limit variant
///    (`XML_LIMIT_*`), which is intentionally treated as document-side.
///    Swallowing cancellation/timeout here would let arbitrary nesting
///    depth in an *undeclared* entry silently fail the whole operation,
///    when nesting depth is a property of the document and this arm's rule
///    for document-side failures is "unreadable means skip it".
/// 2. Anything else is skipped without raising a diagnostic (this arm makes
///    no completeness claim about undeclared entries) — but only after
///    calling `control.check()` first, so that a deadline or cancellation
///    firing while parsing the *last* undeclared entry is not lost: on the
///    execution path, a later `serialize(..., control)?` would eventually
///    catch it, but on the postcondition-verification path there is no
///    later call that would catch it, so a genuinely exhausted budget would
///    otherwise surface as `REPAIR_POSTCONDITION_FAILED` — looking like an
///    engine bug when the real cause is the time budget running out.
fn undeclared_part_failure(error: PackageError, control: &ExecutionControl) -> Result<()> {
    if matches!(
        classify_resource_code(error.diagnostic().code.as_str()),
        Some(ResourceCondition::Cancelled | ResourceCondition::DeadlineExceeded)
    ) {
        return Err(error);
    }
    control.check()
}

/// Handles the case where a part declared as XML could not even be read as
/// bytes. The two variants are deliberately classified differently.
fn declared_xml_payload_failure(
    name: &str,
    reason: crate::package_update::UnreadableReason,
) -> PackageError {
    match reason {
        // A resource condition — same code, same shape as when content.xml goes through read_part().
        crate::package_update::UnreadableReason::ResourceLimit { actual, allowed } => {
            PackageError::new(
                Diagnostic::error("LIMIT_ENTRY_SIZE_EXCEEDED")
                    .part(name)
                    .boundary("entryUncompressedBytes", actual, allowed),
            )
        }
        // A document-content condition — a corrupted compression stream genuinely makes this part unreadable.
        crate::package_update::UnreadableReason::ReadFailed => repair_error_with_detail(
            "REPAIR_XML_PART_UNREADABLE",
            format!("{name}: declared an XML media type but unreadable (ReadFailed)"),
        ),
    }
}

/// Candidates that have zero references anywhere in the package.
///
/// The reference corpus is `styles.xml` (excluding the candidates' own
/// declarations), plus `content.xml`, plus **every other well-formed XML
/// entry** in the package.
fn unreferenced_converted_named_styles(
    styles_xot: &Xot,
    styles_document: Node,
    content_xml: &[u8],
    extra: &crate::package_update::ExtraParts,
    control: &ExecutionControl,
) -> Result<Vec<(Node, String)>> {
    let candidates = converted_named_style_candidates(styles_xot, styles_document);
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let declarations: Vec<Node> = candidates.iter().map(|(node, _)| *node).collect();
    let mut referenced = conservative_tokens(styles_xot, styles_document, &declarations);

    let empty: [Node; 0] = [];
    let (content_xot, content_document) = parse(content_xml, control)?;
    referenced.extend(conservative_tokens(&content_xot, content_document, &empty));

    // Entries declared as XML: each one must either parse successfully and
    // join the reference corpus, or cause the whole operation to fail with
    // a named error — there is no silent skip arm here.
    //
    // A validation scanner can tolerate fail-open (the cost is a missed
    // report); this operation deletes styles, so fail-open here means
    // **deleting something that is still referenced**. The direction has
    // to be the opposite of a scanner's.
    //
    // The set of possible underlying parse-failure reasons is owned by the
    // XML layer and can grow independently, so this code does not try to
    // enumerate them; instead, whatever the underlying reason is, it is
    // carried verbatim into the error detail so new reasons are handled
    // automatically without needing to touch this function.
    //
    // Resource and control conditions (`XML_LIMIT_*`, the single-entry size
    // limit, `DEADLINE_EXCEEDED`, `CANCELLED`) are not document-content
    // rejections and pass through using this module's existing resource
    // classifier rather than being treated as a reason to fail the
    // operation.
    for (name, payload) in &extra.declared_xml {
        control.check()?;
        let bytes = payload
            .as_ref()
            .map_err(|reason| declared_xml_payload_failure(name, *reason))?;
        let (xot, document) =
            parse(bytes, control).map_err(|error| declared_xml_parse_failure(name, error))?;
        referenced.extend(conservative_tokens(&xot, document, &empty));
    }

    // Entries not declared as XML: a best-effort opportunity, not a claim.
    //
    // Every one of them is attempted; if it parses, it is deterministically
    // added to the reference corpus, and if it does not parse it is skipped
    // without raising a diagnostic. This arm carries no completeness claim
    // — the only part of this function that claims completeness is the
    // declared-XML loop above.
    //
    // Adding entries here can only make the operation safer: it only ever
    // grows the reference corpus, which can only shrink the set of
    // zero-reference candidates, which can only cause fewer deletions,
    // never more. That is a structural property of the algorithm, not
    // something that depends on the specific inputs constructed against it.
    for bytes in &extra.undeclared {
        control.check()?;
        match parse(bytes, control) {
            Ok((xot, document)) => referenced.extend(conservative_tokens(&xot, document, &empty)),
            // A cancellation or deadline firing while parsing an undeclared
            // entry must not be silently swallowed here: on the execution
            // path a later `serialize(..., control)?` would eventually
            // surface it, but on the postcondition-verification path there
            // is no later call that would catch it, so a genuinely
            // exhausted budget would otherwise surface as
            // `REPAIR_POSTCONDITION_FAILED` — looking like an engine bug
            // when the real cause is the time budget running out. Resource
            // and control conditions are not "this part failed to read",
            // they are a runtime condition, so they propagate unchanged;
            // document-content failures are still skipped without a
            // diagnostic, per this arm's no-completeness-claim contract.
            Err(error) => undeclared_part_failure(error, control)?,
        }
    }

    Ok(candidates
        .into_iter()
        .filter(|(_, name)| !referenced.contains(name))
        .collect())
}

/// Any construction that would make the precondition check unreliable is
/// treated as fail-closed.
///
/// The `delete` operation's family fence is decided **only here** at the
/// core layer: all three public entry points that accept a
/// `RepairOperation` (`measure_repair_metric`, `execute_repair_operation`,
/// `verify_repair_postconditions`) go through this function first. Because
/// `StyleFamily` is shared with `converge`, a new variant that is not
/// explicitly rejected here would silently widen what `delete` accepts,
/// just because `unreferenced_automatic_styles(family)` happens to be able
/// to compute something for it. The `match` below is exhaustive, so the
/// compiler forces a decision here whenever a new variant is added.
fn check_delete_preconditions(xot: &Xot, document: Node, family: StyleFamily) -> Result<()> {
    // `table-cell` is accepted here too. The `match` stays exhaustive with
    // every variant spelled out (never collapsed into a `_ =>` arm) so the
    // compiler still forces a decision here whenever a new variant is added.
    match family {
        StyleFamily::Paragraph | StyleFamily::Text => {}
        StyleFamily::TableCell => {}
        // Keep this explicit so adding another family forces every public
        // entry point through a deliberate precondition decision.
        StyleFamily::TableRow => {}
        // No column-specific precondition, for the same reasons as rows: the
        // projection resolves `table:table-column/@table:style-name` on every
        // column element (a repeated column is one node), and the reference
        // scan that picks deletion candidates (`referenced_tokens`) is
        // family-blind, so a definition still named from an
        // extension-namespace column, or from any other attribute in
        // `content.xml` that can hold a style name, is never a candidate.
        StyleFamily::TableColumn => {}
        // No table-specific precondition, for the same reasons as rows and
        // columns: the projection resolves `table:table/@table:style-name` on
        // every table element, and the family-blind reference scan keeps any
        // definition still named from `loext:table` or from any other
        // attribute that can hold a style name. The one position the scan
        // skips, a table's own `table:name`, is typed as a plain string
        // rather than a style reference, so a style named only there has no
        // user, whatever its family.
        StyleFamily::Table => {}
    }
    // The family test is keyed off direct children of `office:body`; an
    // older "anywhere among descendants" rule could be bypassed by a decoy
    // `office:text` inside another family.
    check_text_or_presentation_body(xot, document)?;

    let automatic = xot
        .descendants(document)
        .find(|node| is_element(xot, *node, OFFICE_NAMESPACE, "automatic-styles"));

    // A parent-style chain is resolved by `(family, name)`. Collect every
    // candidate's **usable family** for each name — a missing or empty
    // `style:family` is recorded as `None` ("no usable family").
    let mut automatic_families: BTreeMap<&str, Vec<Option<&str>>> = BTreeMap::new();
    if let Some(root) = automatic {
        for child in xot.children(root) {
            if !is_element(xot, child, STYLE_NAMESPACE, "style") {
                continue;
            }
            match attribute(xot, child, STYLE_NAMESPACE, "name") {
                Some(name) => {
                    automatic_families
                        .entry(name)
                        .or_default()
                        .push(usable_family(xot, child));
                }
                // Missing style:name: this cannot be classified, and it is not guessed.
                None => return Err(repair_error("REPAIR_STYLE_NAME_MISSING")),
            }
        }
    }

    for node in xot.descendants(document) {
        // A conditional style can switch at runtime, so a static scan cannot determine whether it is unused.
        if is_element(xot, node, STYLE_NAMESPACE, "map") {
            return Err(repair_error("REPAIR_CONDITIONAL_STYLE_UNSUPPORTED"));
        }
        // An automatic-to-automatic inheritance chain (pointing at a common style is normal and is not covered here).
        if is_element(xot, node, STYLE_NAMESPACE, "style")
            && let Some(parent) = attribute(xot, node, STYLE_NAMESPACE, "parent-style-name")
            && let Some(candidates) = automatic_families.get(parent)
        {
            let child_family = usable_family(xot, node);
            // A **symmetric** rule: the chain is allowed only when **both**
            // sides have a usable family **and** they differ. If either
            // side has no usable family, this is conservatively rejected.
            let chain = candidates
                .iter()
                .any(|candidate| match (child_family, *candidate) {
                    (Some(child), Some(found)) => child == found,
                    _ => true,
                });
            if chain {
                return Err(repair_error("REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED"));
            }
        }
    }
    Ok(())
}

/// A **missing** `style:family` and an **empty string** are both treated as
/// "no usable family".
///
/// This matches how `projection.rs::StyleDb` treats it (both are doing a
/// **lookup**), but differs from how the identity ledger elsewhere in this
/// crate treats it (that one uses `Option<String>` to keep a **faithful
/// record**). The two serve different purposes, so they are allowed to
/// differ.
fn usable_family(xot: &Xot, node: Node) -> Option<&str> {
    attribute(xot, node, STYLE_NAMESPACE, "family").filter(|family| !family.is_empty())
}

/// Automatic style nodes that have no reference, found with the same
/// conservative token scan used elsewhere in this module.
///
/// The scan itself is family-blind (it compares tokens by value), so for a
/// **deletion** operation the only possible mistake it can make is keeping
/// too much, which is safe. That holds because the only two positions the
/// scan skips are not references: a style's own `style:name`, and a
/// `table:table` element's own `table:name`. The `family` parameter only
/// decides the **candidate set**.
fn unreferenced_automatic_styles(xot: &Xot, document: Node, family: StyleFamily) -> Vec<Node> {
    let referenced = referenced_tokens(xot, document);
    let Some(automatic) = xot
        .descendants(document)
        .find(|node| is_element(xot, *node, OFFICE_NAMESPACE, "automatic-styles"))
    else {
        return Vec::new();
    };
    xot.children(automatic)
        .filter(|child| {
            is_element(xot, *child, STYLE_NAMESPACE, "style")
                && attribute(xot, *child, STYLE_NAMESPACE, "family") == Some(family.as_str())
                && attribute(xot, *child, STYLE_NAMESPACE, "name")
                    .is_some_and(|name| !referenced.contains(name))
        })
        .collect()
}

/// Measures the current value of the metric. Read-only.
///
/// **The side is always [`MetricSide::Source`]**. This function is the
/// public entry point exported from `lib.rs`, and its meaning is "measure
/// **the content the caller handed me**" — from its point of view, that
/// content is the source. When the engine measures a candidate output
/// itself, it goes through the private [`measure_repair_metric_side`]
/// instead of this function.
///
/// **This is not a public API change**: the signature and return type are
/// unchanged; the only difference is that `converge` now has one more
/// precondition clause, which is deliberately evaluated against **every**
/// source-side call. If callers ever need to measure the **output** side,
/// that would be a genuine public API change requiring its own design
/// review.
pub fn measure_repair_metric(
    operation: &RepairOperation,
    content_xml: &[u8],
    styles_xml: &[u8],
    extra: &crate::package_update::ExtraParts,
    control: &ExecutionControl,
) -> Result<u64> {
    let originals =
        OriginalXmlParts::new([("content.xml", content_xml), ("styles.xml", styles_xml)]);
    measure_repair_metric_side(
        operation,
        content_xml,
        styles_xml,
        &originals,
        extra,
        control,
        MetricSide::Source,
    )
}

fn measure_repair_metric_side(
    operation: &RepairOperation,
    content_xml: &[u8],
    styles_xml: &[u8],
    originals: &OriginalXmlParts<'_>,
    extra: &crate::package_update::ExtraParts,
    control: &ExecutionControl,
    side: MetricSide,
) -> Result<u64> {
    match operation {
        RepairOperation::DeleteUnusedAutomaticStyles { style_family } => {
            let (xot, document) = parse(content_xml, control)?;
            check_delete_preconditions(&xot, document, *style_family)?;
            Ok(unreferenced_automatic_styles(&xot, document, *style_family).len() as u64)
        }
        RepairOperation::ConvergeDuplicateAutomaticStyles { style_family } => {
            let (xot, document) = parse(content_xml, control)?;
            let candidates = converge_candidates(&xot, document, *style_family);
            check_converge_preconditions(&xot, document, *style_family, &candidates, side)?;
            Ok(non_canonical_reference_count(
                &xot,
                document,
                *style_family,
                &candidates.groups,
            ))
        }
        RepairOperation::DeleteUnusedConvertedNamedStyles => {
            // **This check exists because of a real gap that was found**:
            // the registry and operation schema both pin `documentFamily`
            // to `text`, but this variant originally only parsed
            // `styles.xml` and never checked the actual source document —
            // feeding a spreadsheet into a production request returned
            // `exit_code=0`/`status=success` with the output media type
            // still reported as text. The existing `delete` operation
            // checks this via `check_text_document_family()`; this
            // operation doesn't share that precondition path, so it checks
            // independently here.
            // **The request's declared family cannot be trusted on its
            // own** — it is supplied by the model/caller.
            check_text_document_family(content_xml, control)?;
            // **The metric is the candidate count, not the "unreferenced
            // candidate" count.**
            //
            // An earlier version used the latter, which turned out to be
            // non-monotonic on real documents: 103 candidates, 49
            // unreferenced; after deleting those 49, the unreferenced count
            // became **54** — some of the deleted styles were themselves the
            // only reference keeping other candidates alive, so deleting
            // them created more orphans than it removed. `G-2` requires
            // strict improvement, so that metric would have judged every
            // correct deletion as "not improved".
            //
            // The candidate count measures the actual problem (stray
            // definitions) directly, and strictly decreases under this
            // operation.
            let (xot, document) = parse(styles_xml, control)?;
            let _ = (content_xml, extra);
            Ok(converted_named_style_candidates(&xot, document).len() as u64)
        }
        RepairOperation::ExperimentalDropUnusedParagraphStyles { .. } => {
            let (xot, document) = parse(content_xml, control)?;
            Ok(unused_paragraph_styles(&xot, document).len() as u64)
        }
        RepairOperation::RenameConvertedNamedStyles => {
            // The metric name and what it counts are **identical** to
            // `DeleteUnusedConvertedNamedStyles`: the number of named
            // styles directly under `office:styles` that match the
            // fingerprint.
            check_text_document_family(content_xml, control)?;
            let (xot, document) = parse(styles_xml, control)?;
            let _ = extra;
            Ok(converted_named_style_candidates(&xot, document).len() as u64)
        }
        RepairOperation::DeleteDuplicateAutomaticStyleDefinitions { style_family } => {
            let _ = (extra, side);
            let (xot, document) = parse(content_xml, control)?;
            check_dedup_preconditions(&xot, document)?;
            Ok(
                duplicate_definition_surplus(&xot, document, styles_xml, *style_family, control)?
                    .len() as u64,
            )
        }
        RepairOperation::BindDocumentSettings => measure_document_settings(
            originals.require("settings.xml")?,
            side == MetricSide::Source,
            control,
        ),
        RepairOperation::CompleteLayoutGrid => {
            let _ = (content_xml, extra, side);
            measure_layout_grid(styles_xml, control)
        }
        RepairOperation::DisableExternalLeadingUnderWordGridMetrics => {
            let _ = (content_xml, styles_xml, extra, side);
            measure_external_leading(originals.require("settings.xml")?, control)
        }
    }
}

/// Executes a repair operation. Returns the parts actually rewritten, the
/// declared parts, and the before/after metric.
///
/// This function does **not** check `G-1` / `G-2` — that is the package
/// layer's and the engine's responsibility; this function is only
/// responsible for producing the candidate output and measuring it.
pub fn execute_repair_operation(
    content_xml: &[u8],
    styles_xml: &[u8],
    extra: &crate::package_update::ExtraParts,
    operation: &RepairOperation,
    control: &ExecutionControl,
) -> Result<RepairExecution> {
    let originals =
        OriginalXmlParts::new([("content.xml", content_xml), ("styles.xml", styles_xml)]);
    execute_repair_operation_with_parts(&originals, extra, operation, control)
}

pub fn execute_repair_operation_with_parts(
    originals: &OriginalXmlParts<'_>,
    extra: &crate::package_update::ExtraParts,
    operation: &RepairOperation,
    control: &ExecutionControl,
) -> Result<RepairExecution> {
    let content_xml = originals.require("content.xml")?;
    let styles_xml = originals.require("styles.xml")?;
    let before = measure_repair_metric_side(
        operation,
        content_xml,
        styles_xml,
        originals,
        extra,
        control,
        MetricSide::Source,
    )?;
    control.check()?;

    match operation {
        RepairOperation::DeleteUnusedAutomaticStyles { style_family } => {
            let (mut xot, document) = parse(content_xml, control)?;
            check_delete_preconditions(&xot, document, *style_family)?;
            let doomed = unreferenced_automatic_styles(&xot, document, *style_family);
            for node in doomed {
                xot.remove(node)
                    .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
            }
            let content = serialize(&xot, document, control)?;
            let after = measure_repair_metric_side(
                operation,
                &content,
                styles_xml,
                originals,
                extra,
                control,
                MetricSide::Rewritten,
            )?;
            Ok(RepairExecution {
                rewritten: vec![("content.xml".to_owned(), content)],
                declared_parts: operation.declared_parts(),
                metric: RepairMetric {
                    name: operation.metric_name().to_owned(),
                    direction: operation.metric_direction(),
                    before,
                    after,
                },
                renamed: Vec::new(),
            })
        }
        RepairOperation::DeleteUnusedConvertedNamedStyles => {
            let (mut xot, document) = parse(styles_xml, control)?;
            let doomed =
                unreferenced_converted_named_styles(&xot, document, content_xml, extra, control)?;
            for (node, _) in doomed {
                xot.remove(node)
                    .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
            }
            let styles = serialize(&xot, document, control)?;
            let after = measure_repair_metric_side(
                operation,
                content_xml,
                &styles,
                originals,
                extra,
                control,
                MetricSide::Rewritten,
            )?;
            Ok(RepairExecution {
                // **Only `styles.xml` is rewritten.** `content.xml` not
                // appearing in this list means "not declared, not
                // rewritten" — `G-1` enforces that byte-for-byte.
                rewritten: vec![("styles.xml".to_owned(), styles)],
                declared_parts: operation.declared_parts(),
                metric: RepairMetric {
                    name: operation.metric_name().to_owned(),
                    direction: operation.metric_direction(),
                    before,
                    after,
                },
                renamed: Vec::new(),
            })
        }
        RepairOperation::ConvergeDuplicateAutomaticStyles { style_family } => {
            let (mut xot, document) = parse(content_xml, control)?;
            let candidates = converge_candidates(&xot, document, *style_family);
            check_converge_preconditions(
                &xot,
                document,
                *style_family,
                &candidates,
                MetricSide::Source,
            )?;
            let groups = candidates.groups;
            // Map each non-canonical member to its group's canonical name.
            let mut rename: BTreeMap<String, String> = BTreeMap::new();
            for group in &groups {
                for member in &group.non_canonical {
                    rename.insert(member.clone(), group.canonical.clone());
                }
            }
            let carriers = style_family.carriers();
            let targets: Vec<(Node, String, &'static str, &'static str)> = xot
                .descendants(document)
                .filter_map(|node| {
                    carriers.chunks_exact(2).find_map(|carrier| {
                        let (element_namespace, element_local) = carrier[0];
                        let (attribute_namespace, attribute_local) = carrier[1];
                        if !is_element(&xot, node, element_namespace, element_local) {
                            return None;
                        }
                        attribute(&xot, node, attribute_namespace, attribute_local)
                            .and_then(|name| rename.get(name))
                            .map(|canonical| {
                                (
                                    node,
                                    canonical.clone(),
                                    attribute_namespace,
                                    attribute_local,
                                )
                            })
                    })
                })
                .collect();
            for (node, canonical, attribute_namespace, attribute_local) in targets {
                let ns = xot.add_namespace(attribute_namespace);
                let style_name = xot.add_name_ns(attribute_local, ns);
                xot.attributes_mut(node).insert(style_name, canonical);
            }
            let content = serialize(&xot, document, control)?;
            let after = measure_repair_metric_side(
                operation,
                &content,
                styles_xml,
                originals,
                extra,
                control,
                MetricSide::Rewritten,
            )?;
            Ok(RepairExecution {
                rewritten: vec![("content.xml".to_owned(), content)],
                declared_parts: operation.declared_parts(),
                metric: RepairMetric {
                    name: operation.metric_name().to_owned(),
                    direction: operation.metric_direction(),
                    before,
                    after,
                },
                renamed: Vec::new(),
            })
        }
        RepairOperation::RenameConvertedNamedStyles => {
            check_text_document_family(content_xml, control)?;
            let (mut styles_xot, styles_document) = parse(styles_xml, control)?;

            // `P2'` runs right after `styles.xml` parses successfully,
            // before anything else. Its needle set is the **declaration-side
            // candidates** (fence clauses 1 and 2) — it doesn't look at
            // references, so there's no circularity.
            check_rename_p2_prime(&styles_xot, styles_document, extra, control)?;

            let targets = referenced_converted_named_styles(
                &styles_xot,
                styles_document,
                content_xml,
                extra,
                control,
            )?;
            check_rename_p1(
                &styles_xot,
                styles_document,
                content_xml,
                extra,
                &targets,
                control,
            )?;

            let occupied =
                rename_occupied_initial(&styles_xot, styles_document, content_xml, control)?;
            let plan = assign_renamed_names(&styles_xot, &targets, &occupied);
            let mapping: BTreeMap<String, String> = plan
                .iter()
                .map(|(_, old, new)| (old.clone(), new.clone()))
                .collect();
            // Postcondition 3 needs the declaration-site key captured
            // **before** the rewrite, because (a) is about to change
            // `style:name`.
            let renamed: Vec<RenamedStyle> = plan
                .iter()
                .map(|(node, old, new)| RenamedStyle {
                    site: declaration_site_key(&styles_xot, styles_document, *node),
                    old_name: old.clone(),
                    new_name: new.clone(),
                })
                .collect();

            rewrite_renamed_part(
                &mut styles_xot,
                styles_document,
                "styles.xml",
                &plan,
                &mapping,
            )?;
            let styles = serialize(&styles_xot, styles_document, control)?;

            let (mut content_xot, content_document) = parse(content_xml, control)?;
            rewrite_renamed_part(
                &mut content_xot,
                content_document,
                "content.xml",
                &[],
                &mapping,
            )?;
            let content = serialize(&content_xot, content_document, control)?;

            let after = measure_repair_metric_side(
                operation,
                &content,
                &styles,
                originals,
                extra,
                control,
                MetricSide::Rewritten,
            )?;
            Ok(RepairExecution {
                rewritten: vec![
                    ("styles.xml".to_owned(), styles),
                    ("content.xml".to_owned(), content),
                ],
                declared_parts: operation.declared_parts(),
                metric: RepairMetric {
                    name: operation.metric_name().to_owned(),
                    direction: operation.metric_direction(),
                    before,
                    after,
                },
                renamed,
            })
        }
        RepairOperation::DeleteDuplicateAutomaticStyleDefinitions { style_family } => {
            let (mut xot, document) = parse(content_xml, control)?;
            check_dedup_preconditions(&xot, document)?;
            let doomed =
                duplicate_definition_surplus(&xot, document, styles_xml, *style_family, control)?;
            for node in doomed {
                xot.remove(node)
                    .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
            }
            let content = serialize(&xot, document, control)?;
            let after = measure_repair_metric_side(
                operation,
                &content,
                styles_xml,
                originals,
                extra,
                control,
                MetricSide::Rewritten,
            )?;
            Ok(RepairExecution {
                rewritten: vec![("content.xml".to_owned(), content)],
                declared_parts: operation.declared_parts(),
                metric: RepairMetric {
                    name: operation.metric_name().to_owned(),
                    direction: operation.metric_direction(),
                    before,
                    after,
                },
                renamed: Vec::new(),
            })
        }
        RepairOperation::ExperimentalDropUnusedParagraphStyles { sabotage_part } => {
            let (mut xot, document) = parse(content_xml, control)?;
            let doomed = unused_paragraph_styles(&xot, document);
            for node in doomed {
                xot.remove(node)
                    .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
            }
            let content = serialize(&xot, document, control)?;
            let after = measure_repair_metric_side(
                operation,
                &content,
                styles_xml,
                originals,
                extra,
                control,
                MetricSide::Rewritten,
            )?;

            let mut rewritten = vec![("content.xml".to_owned(), content)];
            if let Some(part) = sabotage_part {
                // Test path: rewrites an undeclared part so that `G-1`
                // must catch it.
                if part != "styles.xml" {
                    return Err(repair_error("REPAIR_SABOTAGE_PART_UNSUPPORTED"));
                }
                let (styles_xot, styles_document) = parse(styles_xml, control)?;
                let mut bytes = serialize(&styles_xot, styles_document, control)?;
                bytes.extend_from_slice(b"<!-- undeclared-part rewrite sabotage -->");
                rewritten.push((part.clone(), bytes));
            }

            Ok(RepairExecution {
                rewritten,
                declared_parts: operation.declared_parts(),
                metric: RepairMetric {
                    name: operation.metric_name().to_owned(),
                    direction: operation.metric_direction(),
                    before,
                    after,
                },
                renamed: Vec::new(),
            })
        }
        RepairOperation::DisableExternalLeadingUnderWordGridMetrics => {
            let settings = rewrite_external_leading(originals.require("settings.xml")?, control)?;
            let after = measure_external_leading(&settings, control)?;
            Ok(RepairExecution {
                rewritten: vec![("settings.xml".to_owned(), settings)],
                declared_parts: operation.declared_parts(),
                metric: RepairMetric {
                    name: operation.metric_name().to_owned(),
                    direction: operation.metric_direction(),
                    before,
                    after,
                },
                renamed: Vec::new(),
            })
        }
        RepairOperation::BindDocumentSettings => {
            let settings = rewrite_document_settings(originals.require("settings.xml")?, control)?;
            let after = measure_document_settings(&settings, false, control)?;
            Ok(RepairExecution {
                rewritten: vec![("settings.xml".to_owned(), settings)],
                declared_parts: operation.declared_parts(),
                metric: RepairMetric {
                    name: operation.metric_name().to_owned(),
                    direction: operation.metric_direction(),
                    before,
                    after,
                },
                renamed: Vec::new(),
            })
        }
        RepairOperation::CompleteLayoutGrid => {
            let styles = rewrite_layout_grid(styles_xml, control)?;
            let after = measure_repair_metric_side(
                operation,
                content_xml,
                &styles,
                originals,
                extra,
                control,
                MetricSide::Rewritten,
            )?;
            Ok(RepairExecution {
                rewritten: vec![("styles.xml".to_owned(), styles)],
                declared_parts: operation.declared_parts(),
                metric: RepairMetric {
                    name: operation.metric_name().to_owned(),
                    direction: operation.metric_direction(),
                    before,
                    after,
                },
                renamed: Vec::new(),
            })
        }
    }
}

/// **Per-operation** postconditions.
///
/// The declared-parts and metric-improvement checks are the generic
/// action-layer gates; this function is where
/// each operation declares "nothing may change except the change I
/// declared". Both `plan` and `commit` run this check.
///
/// The caller supplies `control` with its **own dedicated budget**:
/// postconditions are a gate, so a timeout must fail closed — there is no
/// "undetermined" outcome here, deliberately unlike the three-way
/// verification verdict used elsewhere.
pub fn verify_repair_postconditions(
    operation: &RepairOperation,
    original_content: &[u8],
    original_styles: &[u8],
    extra: &crate::package_update::ExtraParts,
    execution: &RepairExecution,
    control: &ExecutionControl,
) -> Result<()> {
    let originals = OriginalXmlParts::new([
        ("content.xml", original_content),
        ("styles.xml", original_styles),
    ]);
    verify_repair_postconditions_with_parts(operation, &originals, extra, execution, control)
}

pub fn verify_repair_postconditions_with_parts(
    operation: &RepairOperation,
    originals: &OriginalXmlParts<'_>,
    extra: &crate::package_update::ExtraParts,
    execution: &RepairExecution,
    control: &ExecutionControl,
) -> Result<()> {
    let original_content = originals.require("content.xml")?;
    let original_styles = originals.require("styles.xml")?;
    match operation {
        // The test-only operation exists to exercise the gate machinery; it
        // declares no postconditions of its own.
        RepairOperation::ExperimentalDropUnusedParagraphStyles { .. } => Ok(()),
        RepairOperation::RenameConvertedNamedStyles => verify_rename_postconditions(
            original_content,
            original_styles,
            extra,
            execution,
            control,
        ),
        RepairOperation::ConvergeDuplicateAutomaticStyles { style_family } => {
            let rewritten = execution
                .rewritten
                .iter()
                .find(|(name, _)| name == "content.xml")
                .map(|(_, bytes)| bytes.as_slice())
                .ok_or_else(|| repair_error("REPAIR_POSTCONDITION_INPUT_MISSING"))?;
            verify_converge_postconditions(
                original_content,
                original_styles,
                rewritten,
                *style_family,
                control,
            )
        }
        RepairOperation::DeleteUnusedAutomaticStyles { style_family } => {
            // The postcondition entry point also goes through the same
            // family fence.
            {
                let (xot, document) = parse(original_content, control)?;
                check_delete_preconditions(&xot, document, *style_family)?;
            }
            let rewritten = execution
                .rewritten
                .iter()
                .find(|(name, _)| name == "content.xml")
                .map(|(_, bytes)| bytes.as_slice())
                .ok_or_else(|| repair_error("REPAIR_POSTCONDITION_INPUT_MISSING"))?;
            verify_delete_postconditions(
                original_content,
                original_styles,
                rewritten,
                *style_family,
                control,
            )
        }
        RepairOperation::DeleteUnusedConvertedNamedStyles => {
            let rewritten = execution
                .rewritten
                .iter()
                .find(|(name, _)| name == "styles.xml")
                .map(|(_, bytes)| bytes.as_slice())
                .ok_or_else(|| repair_error("REPAIR_POSTCONDITION_INPUT_MISSING"))?;
            verify_converted_named_style_postconditions(
                original_content,
                original_styles,
                extra,
                rewritten,
                execution,
                control,
            )
        }
        RepairOperation::DeleteDuplicateAutomaticStyleDefinitions { style_family } => {
            let rewritten = execution
                .rewritten
                .iter()
                .find(|(name, _)| name == "content.xml")
                .map(|(_, bytes)| bytes.as_slice())
                .ok_or_else(|| repair_error("REPAIR_POSTCONDITION_INPUT_MISSING"))?;
            if execution.rewritten.len() != 1
                || execution.metric.name != operation.metric_name()
                || execution.metric.direction != MetricDirection::Decreasing
                || execution.metric.after != 0
            {
                return Err(repair_error("REPAIR_POSTCONDITION_FAILED"));
            }
            verify_dedup_postconditions(
                original_content,
                original_styles,
                rewritten,
                *style_family,
                control,
            )
        }
        RepairOperation::CompleteLayoutGrid => {
            let rewritten = execution
                .rewritten
                .iter()
                .find(|(name, _)| name == "styles.xml")
                .map(|(_, bytes)| bytes.as_slice())
                .ok_or_else(|| repair_error("REPAIR_POSTCONDITION_INPUT_MISSING"))?;
            if execution.rewritten.len() != 1
                || execution.metric.name != operation.metric_name()
                || execution.metric.direction != MetricDirection::Decreasing
                || execution.metric.after != 0
            {
                return Err(repair_error("REPAIR_POSTCONDITION_FAILED"));
            }
            verify_layout_grid_output(original_styles, rewritten, control)
        }
        RepairOperation::DisableExternalLeadingUnderWordGridMetrics => {
            verify_external_leading_postconditions(
                operation,
                originals.require("settings.xml")?,
                execution,
                control,
            )
        }
        RepairOperation::BindDocumentSettings => {
            let original = originals.require("settings.xml")?;
            let (source_xot, source_document) = parse_settings(original, control)?;
            check_settings_applicability(&source_xot, source_document)?;
            let rewritten = execution
                .rewritten
                .iter()
                .find(|(name, _)| name == "settings.xml")
                .map(|(_, bytes)| bytes.as_slice())
                .ok_or_else(|| repair_error("REPAIR_POSTCONDITION_INPUT_MISSING"))?;
            if execution.rewritten.len() != 1
                || execution.metric.name != operation.metric_name()
                || execution.metric.direction != MetricDirection::Decreasing
                || execution.metric.before != 2
                || execution.metric.after != 0
            {
                return Err(repair_error("REPAIR_POSTCONDITION_FAILED"));
            }

            let (xot, document) = parse_settings(rewritten, control)?;
            let root = settings_root(&xot, document)?;
            let ooo_binding_is_exact = xot.namespaces(root).iter().any(|(prefix, namespace)| {
                xot.prefix_str(prefix) == "ooo" && xot.namespace_str(*namespace) == OOO_NAMESPACE
            });
            let Some(item_set) = configuration_item_set(&xot, root) else {
                return Err(repair_error("REPAIR_POSTCONDITION_FAILED"));
            };
            let items: Vec<Node> = xot
                .children(item_set)
                .filter(|node| is_element(&xot, *node, CONFIG_NAMESPACE, "config-item"))
                .collect();
            let closed_set_is_exact = items.len() == WORD_COMPAT_ITEMS.len()
                && WORD_COMPAT_ITEMS.iter().all(|expected| {
                    let matches: Vec<Node> = items
                        .iter()
                        .copied()
                        .filter(|node| {
                            attribute(&xot, *node, CONFIG_NAMESPACE, "name") == Some(*expected)
                        })
                        .collect();
                    matches.len() == 1
                        && attribute(&xot, matches[0], CONFIG_NAMESPACE, "type") == Some("boolean")
                        && xot
                            .descendants(matches[0])
                            .filter_map(|node| xot.text(node).map(|text| text.get().to_owned()))
                            .collect::<String>()
                            == "false"
                });
            if !ooo_binding_is_exact
                || !closed_set_is_exact
                || missing_word_compat_items(&xot, document)? != 0
            {
                return Err(repair_error("REPAIR_POSTCONDITION_FAILED"));
            }
            Ok(())
        }
    }
}

/// Postconditions for this operation:
///
/// 1. **`content.xml` is not in the rewrite table** — `G-1` only guarantees
///    that a rewriter cannot rewrite parts outside its declared set; it does
///    not catch **over-declaring** a part it never actually touches. This is
///    the first operation to declare something other than `content.xml`, so
///    this check is needed for the first time here.
/// 2. **The deleted set is exactly the zero-reference candidate set** — no
///    more, no fewer, recomputed here rather than trusted from the
///    execution path.
/// 3. **The metric is 0 in the output** — once deletion is done there should
///    be none left; a nonzero value means the deletion did not take effect
///    or the recomputation is inconsistent.
///
/// **Metric improvement is not checked here** — that is `G-2`'s job;
/// duplicating it here would misreport "nothing to do" as an engine
/// contract violation.
fn verify_converted_named_style_postconditions(
    original_content: &[u8],
    original_styles: &[u8],
    extra: &crate::package_update::ExtraParts,
    rewritten_styles: &[u8],
    execution: &RepairExecution,
    control: &ExecutionControl,
) -> Result<()> {
    // 1. `content.xml` must not appear in the rewrite table.
    if let Some((undeclared, _)) = execution
        .rewritten
        .iter()
        .find(|(name, _)| name != "styles.xml")
    {
        return Err(repair_error_with_detail(
            "REPAIR_POSTCONDITION_FAILED",
            format!("rewrote a part other than styles.xml: {undeclared}"),
        ));
    }

    let (before_xot, before_doc) = parse(original_styles, control)?;
    let (after_xot, after_doc) = parse(rewritten_styles, control)?;

    let before_names: BTreeSet<String> = converted_named_style_candidates(&before_xot, before_doc)
        .into_iter()
        .map(|(_, name)| name)
        .collect();
    let after_names: BTreeSet<String> = converted_named_style_candidates(&after_xot, after_doc)
        .into_iter()
        .map(|(_, name)| name)
        .collect();

    // 2. The deleted set is **exactly** the zero-reference set computed from
    //    the source — recomputed here, not trusted from the execution path.
    //
    // An earlier version of this check recomputed the doomed set using an
    // **empty** extra corpus and treated the result as an upper bound,
    // requiring only `removed ⊆ expected_doomed`. That comparison was
    // weaker than it looked: a name still referenced from some other part
    // would still fall within that upper bound, so wrongly deleting it
    // would still pass. This was demonstrated with a reference constructed
    // inside `settings.xml`: forging an execution path that behaves as if
    // there were no extra corpus made the old checker return `Ok(())`.
    //
    // The corpus received here is now the same, complete one the selector
    // used, so the check can require exact equality instead of containment.
    let expected_doomed: BTreeSet<String> = unreferenced_converted_named_styles(
        &before_xot,
        before_doc,
        original_content,
        extra,
        control,
    )?
    .into_iter()
    .map(|(_, name)| name)
    .collect();
    let removed: BTreeSet<String> = before_names.difference(&after_names).cloned().collect();
    if removed != expected_doomed {
        let over: Vec<&str> = removed
            .difference(&expected_doomed)
            .map(String::as_str)
            .collect();
        let under: Vec<&str> = expected_doomed
            .difference(&removed)
            .map(String::as_str)
            .collect();
        return Err(repair_error_with_detail(
            "REPAIR_POSTCONDITION_FAILED",
            format!(
                "removal set differs from the recomputed doomed set: extra={over:?} missing={under:?}"
            ),
        ));
    }

    // An earlier condition here required the output's candidate set to be a
    // subset of the input's. It has been removed: disabling that check in
    // isolation left every test still passing, because it turned out to be
    // fully subsumed by the whole-tree rebuild-equality check below — if the
    // output had one extra candidate, its bytes would already differ from
    // the rebuilt result, so the rebuild check would already fail.
    //
    // A guard that can never fail on its own is not defense in depth; it is
    // a false sense of coverage. This repository has run into that shape
    // more than once (a value recorded somewhere that looks like a
    // guarantee but that nothing actually checks), so the guard was removed
    // rather than kept as an unfalsifiable check.

    // 4. **The whole tree, rebuilt, is byte-equal to the output.**
    //
    // The earlier conditions only compare the **set of candidate names**, so
    // a correct-looking drop in candidate count could mask a change to any
    // **non-candidate** node — for example, renaming a user's own style
    // `MyOwnStyle` to `UserStyleChanged` in the output would still pass
    // those checks.
    //
    // This condition instead characterizes the output as **the canonical
    // serialization of the input tree with exactly the doomed nodes
    // removed**: it rebuilds with the same `serialize()` and compares
    // byte-for-byte.
    //
    // **The guarantee's domain is "the normalized XML tree", not "the
    // original input bytes minus that span"**. A `styles.xml` built with
    // namespace aliasing, single-quoted attributes, numeric character
    // references, comments, and processing instructions shows that an
    // honest executor's output is not byte-identical to "the original bytes
    // with just the candidate tags cut out", yet this check still returns
    // `Ok(())` for it — because the executor and the rebuild here share the
    // same parser/serializer, it will not wrongly reject an honest executor,
    // but passing this check does not by itself imply preservation at the
    // level of the original input bytes.
    //
    // If byte-level preservation of the original input bytes is actually
    // required, it needs the source byte spans or a separate byte-level
    // comparator — sharing the same serializer cannot stand in for that.
    let (mut rebuild_xot, rebuild_doc) = parse(original_styles, control)?;
    let doomed_names: BTreeSet<String> = removed.clone();
    let doomed_nodes: Vec<Node> = converted_named_style_candidates(&rebuild_xot, rebuild_doc)
        .into_iter()
        .filter(|(_, name)| doomed_names.contains(name))
        .map(|(node, _)| node)
        .collect();
    for node in doomed_nodes {
        rebuild_xot
            .remove(node)
            .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
    }
    let rebuilt = serialize(&rebuild_xot, rebuild_doc, control)?;
    if rebuilt != rewritten_styles {
        return Err(repair_error_with_detail(
            "REPAIR_POSTCONDITION_FAILED",
            "styles.xml is not the canonical serialization of the input tree with exactly the doomed styles removed",
        ));
    }

    // 4. The metric must actually reach 0.
    // **This function deliberately does not check whether the metric
    // improved.**
    //
    // That is `G-2`'s job, which the engine runs after this function; when
    // there is nothing to do it reports `REPAIR_METRIC_NOT_IMPROVED`, which
    // is a **termination signal, not an error**. An earlier version added an
    // assertion here requiring "at least one deletion", which turned a
    // document with `removed=0` into `REPAIR_POSTCONDITION_FAILED` (an
    // engine-contract violation) — measured to misclassify 3 out of 3 such
    // documents, **reporting "this document is already clean" as "the tool
    // is broken"**.
    //
    // **A single pass is not guaranteed to bring the metric down to 0, and
    // that is intentional**: the fence is decided by zero references in the
    // **source**, but deleting a style can turn a candidate that was only
    // referenced by one of the doomed styles into a new orphan (measured:
    // 103 candidates, 49 unreferenced, 54 unreferenced after deletion).
    // Chaining the cleanup further is out of scope for this fence; any
    // remainder is picked up by calling this operation again.
    Ok(())
}

/// `P-5`: no reference to a deleted style, of any kind the schema
/// recognizes, may remain in the **output**.
///
/// This shares its matching rule with the selector (`referenced_tokens()`):
/// both split values on whitespace, matching ODF's `styleNameRefs`
/// `rng:list` type. They deliberately do not share anything else — carrier
/// enumeration, code path, which tree each one walks, or what question each
/// one is answering.
///
/// Zero false positives follows from a simple set argument: the selector's
/// inclusion condition is `!referenced_tokens(input).contains(name)`, and
/// that scan is **family-blind**, so the deleted set is disjoint from the
/// input's reference set; and the output's schema-recognized reference set
/// is a subset of the output's overall reference set, which is itself a
/// subset of the input's (deleting styles cannot create new references).
///
/// The first subset step needs `referenced_tokens()` to read every position
/// scanned here. It skips exactly two positions — a style's own
/// `style:name` and a `table:table` element's own `table:name` — and
/// neither is in `content_reference_carriers()`: the first is a declaration
/// the classification never lists, the second is classified
/// `NotAReference`. `referenced_tokens_skips_no_reference_carrier` pins both.
///
/// Scanning the three carrier kinds the schema classifies as references
/// (excluding `NotAReference`) is therefore sufficient to catch every
/// reference that could possibly survive.
fn deleted_styles_still_referenced(
    xot: &Xot,
    document: Node,
    deleted: &BTreeSet<&str>,
    control: &ExecutionControl,
) -> Result<Option<String>> {
    if deleted.is_empty() {
        return Ok(None);
    }
    let carriers = crate::projection::content_reference_carriers();
    let mut seen: u32 = 0;
    for node in xot.descendants(document) {
        seen = seen.wrapping_add(1);
        if seen.is_multiple_of(4096) {
            control.check()?;
        }
        let Some(element) = xot.element(node) else {
            continue;
        };
        let (element_local, element_namespace) = xot.name_ns_str(element.name());
        for (name, value) in xot.attributes(node).iter() {
            let (local, namespace) = xot.name_ns_str(name);
            if !carriers.contains(&(element_namespace, element_local, namespace, local)) {
                continue;
            }
            for token in value.split_whitespace() {
                if deleted.contains(token) {
                    // `cause` must carry the specific boundary that failed.
                    return Ok(Some(format!(
                        "{token}@{element_namespace}:{element_local}@{namespace}:{local}"
                    )));
                }
            }
        }
    }
    Ok(None)
}

/// The automatic style definition named `name` in the given family.
///
/// Returns `Some` only when **exactly one** such definition exists; returns
/// `None` if it is missing or not unique — `repair`'s accepted inputs allow
/// duplicate definitions with the same name (the ledger used elsewhere is a
/// multiset for exactly this reason), which means "the definition of `X`"
/// is not always well-defined.
fn unique_definition(xot: &Xot, document: Node, family: StyleFamily, name: &str) -> Option<Node> {
    let mut found = None;
    for (candidate, node) in automatic_styles_of(xot, document, family) {
        if candidate != name {
            continue;
        }
        if found.is_some() {
            return None; // not unique
        }
        found = Some(node);
    }
    found
}

/// `Q-7`: whether the old and new definitions are equal on every observable
/// aspect **except the root `style:name`**.
///
/// This walks the tree directly with `node_equal()` rather than going
/// through the `canonical_subtree()` string encoding, so it does not share
/// its computation with that path.
fn definitions_equivalent(
    xot: &Xot,
    left: Node,
    right: Node,
    control: &ExecutionControl,
) -> Result<bool> {
    let (Some(a), Some(b)) = (xot.element(left), xot.element(right)) else {
        return Ok(false);
    };
    if xot.name_ns_str(a.name()) != xot.name_ns_str(b.name())
        || namespace_view(xot, left) != namespace_view(xot, right)
    {
        return Ok(false);
    }
    let without_name = |node: Node| -> Vec<(&str, &str, &str)> {
        let mut view: Vec<(&str, &str, &str)> = attribute_view(xot, node)
            .into_iter()
            .filter(|(namespace, local, _)| !(*namespace == STYLE_NAMESPACE && *local == "name"))
            .collect();
        view.sort_unstable();
        view
    };
    if without_name(left) != without_name(right) {
        return Ok(false);
    }
    let mut left_children = xot.children(left);
    let mut right_children = xot.children(right);
    loop {
        match (left_children.next(), right_children.next()) {
            (None, None) => return Ok(true),
            (Some(a), Some(b)) => {
                if !trees_equal(xot, a, xot, b, control)? {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
}

/// Canonical serialization: **injective**, and its observable surface
/// covers **every node kind**.
///
/// Wire grammar:
///
/// ```text
/// node     ::= 'E' element | 'T' lenstr | 'C' lenstr
///            | 'P' lenstr lenstr lenstr | 'D' count node*
///            | 'A' | 'N'                      ; a tree's children are never these two (see the test below)
/// element  ::= lenstr lenstr                  ; namespace, local (expanded name)
///              count attr*                    ; attributes, sorted by (namespace, local)
///              count nsdecl*                  ; namespace declarations, sorted by (prefix, uri)
///              count node*                    ; children, in document order
/// attr     ::= lenstr lenstr lenstr
/// nsdecl   ::= lenstr lenstr
/// lenstr   ::= DIGIT+ ':' <exactly that many bytes of content>
/// count    ::= DIGIT+ ':'
/// ```
///
/// **Injective**: the length field is decimal digits with no `:` in it, so
/// scanning to the first `:` uniquely determines its extent; reading exactly
/// that many bytes as content means the content can contain any byte without
/// ambiguity; the one-byte type tags have mutually exclusive values; and
/// `count` makes a sequence's length known before its elements are read. The
/// encoding is therefore self-delimiting: a byte string decodes into at most
/// one structure, so `encode(a) == encode(b)` implies `a` and `b` are
/// identical on this observable surface.
///
/// **This replaces an earlier encoding** that joined fields with
/// `\u{1f}`/`|()` separators without escaping them, which could collide on
/// perfectly legal XML.
fn canonical_subtree(xot: &Xot, node: Node, drop_root_style_name: bool) -> String {
    let mut out = String::new();
    encode_node(xot, node, drop_root_style_name, &mut out);
    out
}

fn push_lenstr(out: &mut String, value: &str) {
    // The length is counted in **bytes**, matching `value`'s UTF-8 representation.
    out.push_str(&value.len().to_string());
    out.push(':');
    out.push_str(value);
}

fn push_count(out: &mut String, count: usize) {
    out.push_str(&count.to_string());
    out.push(':');
}

fn encode_node(xot: &Xot, node: Node, drop_style_name: bool, out: &mut String) {
    match xot.value(node) {
        Value::Element(element) => {
            out.push('E');
            let (local, namespace) = xot.name_ns_str(element.name());
            push_lenstr(out, namespace);
            push_lenstr(out, local);
            // The sort key is a **tuple**, not a `format!("{ns}:{local}")`
            // concatenation — a concatenated key is exactly the shape that
            // could collide.
            let mut attributes: Vec<(&str, &str, &str)> = xot
                .attributes(node)
                .iter()
                .filter_map(|(name, value)| {
                    let (local, namespace) = xot.name_ns_str(name);
                    if drop_style_name && local == "name" && namespace == STYLE_NAMESPACE {
                        return None;
                    }
                    Some((namespace, local, value.as_str()))
                })
                .collect();
            attributes.sort_unstable();
            push_count(out, attributes.len());
            for (namespace, local, value) in attributes {
                push_lenstr(out, namespace);
                push_lenstr(out, local);
                push_lenstr(out, value);
            }
            let namespaces = namespace_view(xot, node);
            push_count(out, namespaces.len());
            for (prefix, uri) in namespaces {
                push_lenstr(out, prefix);
                push_lenstr(out, uri);
            }
            let children: Vec<Node> = xot.children(node).collect();
            push_count(out, children.len());
            for child in children {
                // `style:name` is stripped only on the **root node**.
                encode_node(xot, child, false, out);
            }
        }
        Value::Text(text) => {
            out.push('T');
            push_lenstr(out, text.get());
        }
        Value::Comment(comment) => {
            out.push('C');
            push_lenstr(out, comment.get());
        }
        Value::ProcessingInstruction(instruction) => {
            out.push('P');
            // The target is a `NameId` — it must be compared by its string
            // form, not the id itself.
            let (local, namespace) = xot.name_ns_str(instruction.target());
            push_lenstr(out, namespace);
            push_lenstr(out, local);
            push_lenstr(out, instruction.data().unwrap_or(""));
        }
        Value::Document => {
            out.push('D');
            let children: Vec<Node> = xot.children(node).collect();
            push_count(out, children.len());
            for child in children {
                encode_node(xot, child, false, out);
            }
        }
        // `children()` never yields an attribute or namespace node — pinned
        // by a dedicated regression test below. The injectivity claim above
        // is therefore scoped to **a tree's child nodes**.
        Value::Attribute(_) => out.push('A'),
        Value::Namespace(_) => out.push('N'),
    }
}

/// `P-3`: compares each retained style element for being unchanged (**keeps
/// `style:name`**).
fn canonical_style(xot: &Xot, node: Node) -> String {
    canonical_subtree(xot, node, false)
}

/// Fingerprint: canonical serialization with the root node's `style:name`
/// **removed**.
fn style_fingerprint(xot: &Xot, node: Node) -> String {
    canonical_subtree(xot, node, true)
}

/// A group of fully duplicate styles.
#[derive(Debug, Clone)]
struct DuplicateGroup {
    /// The canonical member's name. The literal definition is "the
    /// lexicographically smallest style name **within the group**"; the
    /// implementation instead takes the smallest name within the
    /// **`with_users` subset** — the two diverge when the group's
    /// lexicographically smallest member happens to be an orphan. This has
    /// no safety consequence (both candidates are fingerprint-equivalent,
    /// determinism is preserved, and it avoids reviving an orphan in a way
    /// that would interfere with the downstream pipeline), but it is a
    /// known gap between the literal definition and the implementation.
    canonical: String,
    /// Non-canonical members that have at least one user.
    non_canonical: BTreeSet<String>,
    /// Every member of the group (including orphans; used by the
    /// precondition check).
    members: BTreeSet<String>,
}

/// The automatic style nodes for the given family (direct children of
/// `office:automatic-styles`).
fn automatic_styles_of(xot: &Xot, document: Node, family: StyleFamily) -> Vec<(String, Node)> {
    let Some(automatic) = xot
        .descendants(document)
        .find(|node| is_element(xot, *node, OFFICE_NAMESPACE, "automatic-styles"))
    else {
        return Vec::new();
    };
    xot.children(automatic)
        .filter(|child| {
            is_element(xot, *child, STYLE_NAMESPACE, "style")
                && attribute(xot, *child, STYLE_NAMESPACE, "family") == Some(family.as_str())
        })
        .filter_map(|child| {
            attribute(xot, child, STYLE_NAMESPACE, "name").map(|name| (name.to_owned(), child))
        })
        .collect()
}

/// Same-name definition runs in the operation's deliberately narrow view:
/// direct children of the first `office:automatic-styles` container, in the
/// requested family. Both runs and copies preserve document order because
/// that order decides which copy survives.
fn duplicate_definition_runs(
    xot: &Xot,
    document: Node,
    family: StyleFamily,
) -> Vec<(String, Vec<Node>)> {
    let mut order = Vec::new();
    let mut by_name: BTreeMap<String, Vec<Node>> = BTreeMap::new();
    for (name, node) in automatic_styles_of(xot, document, family) {
        let copies = by_name.entry(name.clone()).or_default();
        if copies.is_empty() {
            order.push(name);
        }
        copies.push(node);
    }
    order
        .into_iter()
        .filter_map(|name| {
            let copies = by_name.remove(&name)?;
            (copies.len() >= 2).then_some((name, copies))
        })
        .collect()
}

/// Returns every surplus copy, preserving the first copy in document order.
fn duplicate_definition_surplus(
    xot: &Xot,
    document: Node,
    styles_xml: &[u8],
    family: StyleFamily,
    control: &ExecutionControl,
) -> Result<Vec<Node>> {
    let runs = duplicate_definition_runs(xot, document, family);
    if runs.is_empty() {
        return Ok(Vec::new());
    }

    // Deletion is sound only when both first-wins and last-wins name
    // resolution choose definitions with identical content. A divergent
    // copy breaks that argument, so one such run refuses the whole document.
    for (_, copies) in &runs {
        let first = canonical_style(xot, copies[0]);
        if copies[1..]
            .iter()
            .any(|copy| canonical_style(xot, *copy) != first)
        {
            return Err(repair_error("REPAIR_DIVERGENT_DUPLICATE_STYLE_DEFINITION"));
        }
    }

    // Every definition of a name being deduplicated must be inside the
    // selector's view. The scan deliberately ignores style family: a
    // same-name definition in another family can still change which node a
    // name-only resolver selects. It covers both later/nested containers in
    // content.xml and the other standard style part.
    let duplicated: BTreeSet<&str> = runs.iter().map(|(name, _)| name.as_str()).collect();
    let container = xot
        .descendants(document)
        .find(|node| is_element(xot, *node, OFFICE_NAMESPACE, "automatic-styles"));
    for node in xot.descendants(document) {
        if !is_element(xot, node, STYLE_NAMESPACE, "style") {
            continue;
        }
        let Some(name) = attribute(xot, node, STYLE_NAMESPACE, "name") else {
            continue;
        };
        if duplicated.contains(name) && xot.parent(node) != container {
            return Err(repair_error("REPAIR_DUPLICATE_DEFINITION_OUTSIDE_VIEW"));
        }
    }

    let (styles_xot, styles_document) = parse(styles_xml, control)?;
    for node in styles_xot.descendants(styles_document) {
        if is_element(&styles_xot, node, STYLE_NAMESPACE, "style")
            && attribute(&styles_xot, node, STYLE_NAMESPACE, "name")
                .is_some_and(|name| duplicated.contains(name))
        {
            return Err(repair_error("REPAIR_DUPLICATE_DEFINITION_OUTSIDE_VIEW"));
        }
    }

    Ok(runs
        .into_iter()
        .flat_map(|(_, copies)| copies.into_iter().skip(1))
        .collect())
}

/// The missing-name and cross-family collision checks are shared with
/// convergence. Both operations depend on a name resolving to one family in
/// the first automatic-style container, so maintaining two scans would let
/// their acceptance boundaries drift.
fn check_style_name_clauses(xot: &Xot, document: Node) -> Result<()> {
    let mut name_families: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    if let Some(automatic) = xot
        .descendants(document)
        .find(|node| is_element(xot, *node, OFFICE_NAMESPACE, "automatic-styles"))
    {
        for child in xot.children(automatic) {
            if !is_element(xot, child, STYLE_NAMESPACE, "style") {
                continue;
            }
            let Some(name) = attribute(xot, child, STYLE_NAMESPACE, "name") else {
                return Err(repair_error("REPAIR_STYLE_NAME_MISSING"));
            };
            if let Some(family) = attribute(xot, child, STYLE_NAMESPACE, "family") {
                name_families.entry(name).or_default().insert(family);
            }
        }
    }
    if name_families.values().any(|families| families.len() > 1) {
        return Err(repair_error("REPAIR_STYLE_NAME_FAMILY_COLLISION"));
    }
    Ok(())
}

fn check_dedup_preconditions(xot: &Xot, document: Node) -> Result<()> {
    check_text_body(xot, document)?;
    check_style_name_clauses(xot, document)
}

fn attribute_triple_counts(xot: &Xot, root: Node) -> BTreeMap<(String, String, String), usize> {
    let mut counts = BTreeMap::new();
    for node in xot.descendants(root) {
        for (name, value) in xot.attributes(node).iter() {
            let (local, namespace) = xot.name_ns_str(name);
            *counts
                .entry((namespace.to_owned(), local.to_owned(), value.clone()))
                .or_default() += 1;
        }
    }
    counts
}

/// Verifies that the candidate output is exactly the normalized source tree
/// with the selector's surplus nodes removed, and that attribute values
/// outside those removed subtrees are unchanged.
///
/// The selector is intentionally reused here. That makes the verifier agree
/// with the executor, but it also means these postconditions do not
/// independently distinguish keeping the first copy from keeping the last.
/// The executor therefore keeps the first explicitly, while tests pin the
/// observable order.
fn verify_dedup_postconditions(
    original_content: &[u8],
    original_styles: &[u8],
    rewritten_content: &[u8],
    family: StyleFamily,
    control: &ExecutionControl,
) -> Result<()> {
    let (original_xot, original_document) = parse(original_content, control)?;
    check_dedup_preconditions(&original_xot, original_document)?;
    let (new_xot, new_document) = parse(rewritten_content, control)?;

    let runs = duplicate_definition_runs(&original_xot, original_document, family);
    let doomed = duplicate_definition_surplus(
        &original_xot,
        original_document,
        original_styles,
        family,
        control,
    )?;
    for (name, copies) in &runs {
        let Some(survivor) = unique_definition(&new_xot, new_document, family, name) else {
            return Err(repair_error_with_detail(
                "REPAIR_POSTCONDITION_DELETION_SET_MISMATCH",
                format!("duplicate-definition:{name}"),
            ));
        };
        let kept = canonical_style(&new_xot, survivor);
        if copies[1..]
            .iter()
            .any(|copy| canonical_style(&original_xot, *copy) != kept)
        {
            return Err(repair_error_with_detail(
                "REPAIR_POSTCONDITION_STYLE_MODIFIED",
                format!("duplicate-definition:{name}"),
            ));
        }
    }

    let mut expected_attributes = attribute_triple_counts(&original_xot, original_document);
    for node in &doomed {
        for (key, count) in attribute_triple_counts(&original_xot, *node) {
            let Some(remaining) = expected_attributes.get_mut(&key) else {
                return Err(repair_error_with_detail(
                    "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
                    "duplicate-definition-attributes",
                ));
            };
            *remaining -= count;
            if *remaining == 0 {
                expected_attributes.remove(&key);
            }
        }
    }
    if expected_attributes != attribute_triple_counts(&new_xot, new_document) {
        return Err(repair_error_with_detail(
            "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            "duplicate-definition-attributes",
        ));
    }

    let mut rebuilt_xot = original_xot;
    reconstruct_delete(&mut rebuilt_xot, doomed)?;
    if !trees_equal(
        &rebuilt_xot,
        original_document,
        &new_xot,
        new_document,
        control,
    )? {
        return Err(repair_error_with_detail(
            "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            "duplicate-definition-tree",
        ));
    }
    Ok(())
}

/// References the projection can see: the carrier element/attribute QName
/// pairs for `family`.
fn visible_users(xot: &Xot, document: Node, family: StyleFamily) -> BTreeMap<String, usize> {
    let mut users: BTreeMap<String, usize> = BTreeMap::new();
    for node in xot.descendants(document) {
        let name = family.carriers().chunks_exact(2).find_map(|carrier| {
            let (element_namespace, element_local) = carrier[0];
            let (attribute_namespace, attribute_local) = carrier[1];
            is_element(xot, node, element_namespace, element_local)
                .then(|| attribute(xot, node, attribute_namespace, attribute_local))
                .flatten()
        });
        if let Some(name) = name.filter(|name| !name.is_empty()) {
            *users.entry(name.to_owned()).or_default() += 1;
        }
    }
    users
}

/// A **bucket**: the set of members in the target family that share the
/// same fingerprint.
///
/// Only buckets with 2 or more members are returned: both the **group**
/// concept and the **clause 9 gate** use a membership threshold of ≥ 2, so a
/// single-member bucket is inert for either.
///
/// This is a **pure refactor**: the bucket-building loop used to live inside
/// [`duplicate_groups`], but clause 9 needs the exact same set of buckets.
/// Pulling it out makes it impossible for the two to build buckets
/// separately and silently drift apart, and it also means
/// `style_fingerprint()` — the most expensive step in this operation — runs
/// only once per precondition check instead of twice.
fn fingerprint_buckets(xot: &Xot, document: Node, family: StyleFamily) -> Vec<BTreeSet<String>> {
    let mut by_fingerprint: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (name, node) in automatic_styles_of(xot, document, family) {
        by_fingerprint
            .entry(style_fingerprint(xot, node))
            .or_default()
            .insert(name);
    }
    by_fingerprint
        .into_values()
        .filter(|members| members.len() >= 2)
        .collect()
}

/// The full output of one bucket-building pass: the **non-group buckets**,
/// and the groups derived from the buckets.
///
/// Buckets are built and users are counted exactly once per precondition
/// check.
///
/// **Why split into `non_group_buckets` and `groups` instead of "all
/// buckets plus a user count"**: clause 9's first condition (fewer than 2
/// members with at least one carrier-level user) and [`group_of_bucket`]'s
/// exclusion condition are **the same predicate** — the closure argument
/// for the gate depends on this being literally true. If the gate recounted
/// users itself, that predicate would have two separate implementations,
/// and the argument would degrade from a structural guarantee into "these
/// two happen to agree today". Instead: **a bucket either becomes a group,
/// or it falls into `non_group_buckets`** — the gate only looks at the
/// latter, so its first condition never needs to be (and cannot be)
/// recomputed.
struct ConvergeCandidates {
    /// Buckets with 2 or more members that did **not** pass the
    /// group-inclusion condition — i.e. where `with_users.len() < 2` holds.
    /// This set is **exactly** the gate's domain.
    non_group_buckets: Vec<BTreeSet<String>>,
    /// Buckets that passed the group-inclusion condition.
    groups: Vec<DuplicateGroup>,
}

fn converge_candidates(xot: &Xot, document: Node, family: StyleFamily) -> ConvergeCandidates {
    let users = visible_users(xot, document, family);
    let mut non_group_buckets = Vec::new();
    let mut groups = Vec::new();
    for members in fingerprint_buckets(xot, document, family) {
        match group_of_bucket(&members, &users) {
            Some(group) => groups.push(group),
            None => non_group_buckets.push(members),
        }
    }
    ConvergeCandidates {
        non_group_buckets,
        groups,
    }
}

/// Group-inclusion condition: at least 2 members (guaranteed by
/// [`fingerprint_buckets`]), and at least 2 of those members each have ≥ 1
/// user.
fn group_of_bucket(
    members: &BTreeSet<String>,
    users: &BTreeMap<String, usize>,
) -> Option<DuplicateGroup> {
    let with_users: BTreeSet<String> = members
        .iter()
        .filter(|name| users.get(*name).copied().unwrap_or(0) > 0)
        .cloned()
        .collect();
    if with_users.len() < 2 {
        return None;
    }
    // Canonical is the lexicographically smallest name. `BTreeSet` already
    // iterates in that order.
    let mut iter = with_users.iter();
    let canonical = iter.next().expect("non-empty").clone();
    Some(DuplicateGroup {
        non_canonical: iter.cloned().collect(),
        canonical,
        members: members.clone(),
    })
}

/// Group-inclusion condition: at least 2 members, and at least 2 of them
/// each have ≥ 1 user.
fn duplicate_groups(xot: &Xot, document: Node, family: StyleFamily) -> Vec<DuplicateGroup> {
    converge_candidates(xot, document, family).groups
}

/// Which **side** this precondition check is evaluating.
///
/// `measure_repair_metric()` calls this once for the **source** content and
/// once for the **rewritten** content to get `before`/`after`; any
/// precondition added to `check_converge_preconditions()` therefore
/// automatically gets applied to the engine's own output too. Clause 9 must
/// run **only on the source side**, so an explicit parameter is needed to
/// tell the two calls apart.
///
/// **Why not just move the gate to its own call site**: that would break
/// the required clause ordering, causing `error.message` to flip between
/// reporting clause 3 and clause 9 depending on which ran first — a
/// regression that was caught by a dedicated ordering test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetricSide {
    /// The content the caller supplied — clause 9 runs here.
    Source,
    /// The candidate output the engine just produced — clause 9 does
    /// **not** run here.
    Rewritten,
}

/// The fail-closed preconditions, including clause 9.
///
/// Clause 6 (cross-part users) is **structurally always false**, so it is
/// not implemented as a runtime check: an automatic style in `content.xml`
/// is scoped to that part, so `styles.xml` can never reference one.
///
/// **Clause order** matters: document family → clauses 5/8 → **clause 9** →
/// clauses 3/4 → clause 7. Clause 9 must run **before** the
/// `in_group.is_empty()` early return — it exists precisely to catch inputs
/// where there are no groups at all.
///
/// **Single pass**: the values clause 7 and clause 9 need are both computed
/// in the **same** `descendants()` walk. Rescanning per bucket is a triple
/// loop over |candidate buckets| × |document| × |table|, which on a real
/// document with 1,514 paragraph styles took the runtime from 10.40 seconds
/// to 95.89 seconds — enough to trip `RESOURCE_DEADLINE_EXCEEDED`.
fn check_converge_preconditions(
    xot: &Xot,
    document: Node,
    family: StyleFamily,
    candidates: &ConvergeCandidates,
    side: MetricSide,
) -> Result<()> {
    // A document-family precondition, matching the shape of
    // `check_delete_preconditions`. Without it, a non-text document would
    // pass every precondition and only fail later, at the postcondition
    // stage, when the projection rejects the family — reporting
    // `REPAIR_POSTCONDITION_PROJECTION_FAILED` for the same underlying fact
    // that this operation and `delete` would otherwise report two different
    // ways.
    // This call site deliberately accepts presentations while the shared
    // helper remains parameterized for operations whose source fence is
    // still text-only.
    check_text_or_presentation_body(xot, document)?;

    // Clause 5: missing style:name. Clause 8: the same name used across
    // different families. The definition-deduplication operation relies on
    // these exact clauses too, so both use one implementation.
    check_style_name_clauses(xot, document)?;

    let in_group: BTreeSet<&str> = candidates
        .groups
        .iter()
        .flat_map(|group| group.members.iter().map(String::as_str))
        .collect();

    // Clause 10: reject if the target family has **more than one
    // definition with the same name**, and that name is one of the names a
    // group would actually rewrite (its `canonical` or a `non_canonical`
    // member).
    //
    // **Why the predicate is tied to "participates in the rewrite" rather
    // than "is duplicated" / "is in some fingerprint bucket" / "is in a
    // group's `members`"**: each of those broader predicates would turn an
    // input that is `success` today into a rejection — there are
    // constructed cases where the ambiguous name only appears in a
    // non-group bucket, or is an orphan member of a group, and both of
    // those still succeed at the plan+commit protocol boundary today.
    // Tying the check to actual rewrite participation is the only wording
    // consistent with today's behavior in every case.
    //
    // **Runs only on the source side**: `Q-3` guarantees this operation
    // never changes definitions, so the multiplicity on the rewritten side
    // is identical to the source side; re-checking on the `Rewritten` side
    // would only reject the engine's own legitimate output (the same
    // reasoning as clause 9).
    //
    // **The scope must match `automatic_styles_of()`** (direct children of
    // `office:automatic-styles`, filtered to the target family) — the same
    // scope `unique_definition()` uses for `Q-7`. A mismatched scope means a
    // mismatched denominator.
    if side == MetricSide::Source && !candidates.groups.is_empty() {
        let rewritten_names: BTreeSet<&str> = candidates
            .groups
            .iter()
            .flat_map(|group| {
                std::iter::once(group.canonical.as_str())
                    .chain(group.non_canonical.iter().map(String::as_str))
            })
            .collect();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for (name, _) in automatic_styles_of(xot, document, family) {
            if !seen.insert(name.clone()) && rewritten_names.contains(name.as_str()) {
                return Err(repair_error("REPAIR_DUPLICATE_STYLE_DEFINITION"));
            }
        }
    }

    // A **single pass** computes what both clause 7 and clause 9 need.
    //
    // Clause 9 only runs on the source side, and can't fire when the bucket
    // set is empty; clause 7 only matters when there are groups. When
    // neither is needed the whole walk is skipped — so a document with no
    // duplicate candidates costs the same as it did before this check
    // existed.
    let need_gate = side == MetricSide::Source && !candidates.non_group_buckets.is_empty();
    let need_clause_7 = !in_group.is_empty();

    let mut gate_hits: BTreeSet<&str> = BTreeSet::new();
    let mut outside_projection = false;
    if need_gate || need_clause_7 {
        // Clause 9's position table: the positions in the content-side
        // `NodeRef ∪ Chain ∪ KnownUnread` categories that **can refer to
        // this family**, each tagged with its value shape.
        // (element, attribute) position, keyed to whether its value is list-valued.
        type GateLookup =
            BTreeMap<((&'static str, &'static str), (&'static str, &'static str)), bool>;
        let gate_lookup: GateLookup = if need_gate {
            crate::projection::gate_positions(family.as_str())
                .into_iter()
                .map(|(element, attribute, is_list)| ((element, attribute), is_list))
                .collect()
        } else {
            BTreeMap::new()
        };
        // The gate only cares whether **non-group-bucket members** are hit;
        // other names don't need to be tracked.
        let bucket_members: BTreeSet<&str> = candidates
            .non_group_buckets
            .iter()
            .flat_map(|members| members.iter().map(String::as_str))
            .collect();

        for node in xot.descendants(document) {
            let element = xot.element(node).map(|element| {
                let (local, namespace) = xot.name_ns_str(element.name());
                (namespace, local)
            });
            let is_style = element == Some((STYLE_NAMESPACE, "style"));
            for (name_id, value) in xot.attributes(node).iter() {
                let (local, namespace) = xot.name_ns_str(name_id);

                // --- Clause 9: hits at a classified position ---
                if need_gate
                    && let Some(element) = element
                    && let Some(is_list) = gate_lookup.get(&(element, (namespace, local)))
                {
                    if *is_list {
                        // `styleNameRefs` type (`rng:list` of `NCName`) ⇒
                        // split into tokens.
                        for token in value.split_whitespace() {
                            if let Some(member) = bucket_members.get(token) {
                                gate_hits.insert(member);
                            }
                        }
                    } else if let Some(member) = bucket_members.get(value.as_str()) {
                        // Everything else (including `loext:*` attributes
                        // with no OASIS type) ⇒ **compare the whole value
                        // only**.
                        gate_hits.insert(member);
                    }
                }

                // --- Clause 7: reject if a group member is referenced by
                // an attribute the projection cannot read ---
                // Behavior is identical to the original check; this version
                // just compares borrowed values instead of allocating a
                // `String`, and evaluates it in the same walk.
                if !need_clause_7 || outside_projection {
                    continue;
                }
                if is_style && local == "name" && namespace == STYLE_NAMESPACE {
                    continue; // the style's own declaration
                }
                // A table's own name is not a style reference: the ODF
                // schema types `table:table/@table:name` as a plain `string`,
                // not as a style-name reference, and the reference
                // classification lists it as `NotAReference`. Generators name
                // a table after its automatic `table` style, so treating the
                // name as a reference would refuse nearly every such source.
                // Only this element and attribute: `table:name` anywhere
                // else, including `loext:table`, still refuses the source.
                // Clause 9 needs no counterpart: its position table holds only
                // classified reference positions, never `NotAReference` rows.
                if element == Some((TABLE_NAMESPACE, "table"))
                    && local == "name"
                    && namespace == TABLE_NAMESPACE
                {
                    continue;
                }
                let is_visible_carrier = family
                    .carriers()
                    .chunks_exact(2)
                    .any(|carrier| element == Some(carrier[0]) && (namespace, local) == carrier[1]);
                if is_visible_carrier {
                    continue; // a reference the projection can read
                }
                if value
                    .split_whitespace()
                    .any(|token| in_group.contains(token))
                {
                    outside_projection = true;
                }
            }
        }
    }

    // Clause 9: a **bucket** with fewer than 2 whole-value carrier users,
    // but with 2 or more members referenced from a position classified as
    // able to refer to this family ⇒ reject the whole operation.
    //
    // The first condition (fewer than 2 whole-value users) is **not
    // re-evaluated here**: it is exactly the definition of
    // `non_group_buckets` ([`converge_candidates`] routes based on
    // [`group_of_bucket`]'s return value), so "the gate can only ever fire
    // on a non-group bucket" is a fact guaranteed by construction, not two
    // pieces of code that happen to agree — the closure argument for this
    // gate depends on that literally.
    if need_gate {
        for members in &candidates.non_group_buckets {
            let referenced = members
                .iter()
                .filter(|name| gate_hits.contains(name.as_str()))
                .count();
            if referenced >= 2 {
                // Same capability boundary as clause 7 ⇒ the same public
                // error code. The two clauses are **indistinguishable to
                // the caller** on every response field, and that is
                // accepted by design.
                return Err(repair_error("REPAIR_REFERENCE_OUTSIDE_PROJECTION"));
            }
        }
    }

    if in_group.is_empty() {
        return Ok(());
    }

    // Clauses 3/4: **narrowed to group members** (this operation never
    // touches definitions, so the check only needs to look at the members
    // that will actually be renamed).
    let automatic_names: BTreeSet<String> = automatic_styles_of(xot, document, family)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    for (name, node) in automatic_styles_of(xot, document, family) {
        if !in_group.contains(name.as_str()) {
            continue;
        }
        if xot
            .descendants(node)
            .any(|child| is_element(xot, child, STYLE_NAMESPACE, "map"))
        {
            return Err(repair_error("REPAIR_CONDITIONAL_STYLE_UNSUPPORTED"));
        }
        if let Some(parent) = attribute(xot, node, STYLE_NAMESPACE, "parent-style-name")
            && automatic_names.contains(parent)
        {
            return Err(repair_error("REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED"));
        }
    }

    if outside_projection {
        return Err(repair_error("REPAIR_REFERENCE_OUTSIDE_PROJECTION"));
    }
    Ok(())
}

/// The metric: the total count of visible references pointing at a
/// non-canonical member.
fn non_canonical_reference_count(
    xot: &Xot,
    document: Node,
    family: StyleFamily,
    groups: &[DuplicateGroup],
) -> u64 {
    let users = visible_users(xot, document, family);
    groups
        .iter()
        .flat_map(|group| group.non_canonical.iter())
        .map(|name| users.get(name).copied().unwrap_or(0) as u64)
        .sum()
}

/// The **identity** of an automatic style definition: `(style:family, style:name)`.
///
/// `None` means `style:family` is missing; `Some("")` means
/// `style:family=""` — both are reachable and distinct among the inputs this
/// module accepts. **This distinction alone only buys a faithful
/// representation**; the actual discriminating power comes from
/// [`StyleLedger`]'s **multiplicity** and canonical value.
type StyleIdentity = (Option<String>, String);

/// The ledger of automatic style definitions: a sorted multiset that
/// **preserves multiplicity**.
///
/// A map keyed on `style:name` alone would be a **lossy projection**: it is
/// faithful only when every definition in the registration domain has a name
/// and that name is globally unique. Nothing guarantees the latter here (the
/// same name in different families is legal), so legal input can make two
/// definitions overwrite each other in such a map, which would make `P-3`
/// count wrong.
///
/// **Must not be folded back into a map**: even keeping [`StyleIdentity`]'s
/// `Option`, folding away the multiplicity folds away the discriminating
/// power.
type StyleLedger = Vec<(StyleIdentity, String)>;

/// The registration domain: the **direct children** `style:style` of **every**
/// `office:automatic-styles` container in the document tree.
///
/// The container domain covers every container, not just the first one in
/// document order; the rule for which children count is unchanged. This
/// function serves two call sites — `converge`'s `Q-3` and `delete`'s
/// `P-3` — and a first-container-only view produced a distinct bug at each:
/// `converge` would silently change definitions in a second or later
/// container, and `delete`'s `P-3` would falsely reject a document merely
/// because the same key appears in more than one container.
///
/// **Upper bound on what this guarantees**: the protection anchored by this
/// function only holds for definitions inside the registration domain above.
/// Definition subtrees outside that domain (`office:styles`,
/// `office:master-styles`, anywhere outside an `office:*` container) are
/// **not covered** — that unprotected class is orthogonal to container
/// enumeration and is a separate, tracked limitation.
fn automatic_style_ledger(xot: &Xot, document: Node) -> StyleLedger {
    let mut ledger: StyleLedger = Vec::new();
    for automatic in xot
        .descendants(document)
        .filter(|node| is_element(xot, *node, OFFICE_NAMESPACE, "automatic-styles"))
    {
        for child in xot.children(automatic) {
            if is_element(xot, child, STYLE_NAMESPACE, "style")
                && let Some(name) = attribute(xot, child, STYLE_NAMESPACE, "name")
            {
                let family = attribute(xot, child, STYLE_NAMESPACE, "family").map(str::to_owned);
                ledger.push(((family, name.to_owned()), canonical_style(xot, child)));
            }
        }
    }
    // Sorting turns equality comparison into multiset equality, independent
    // of document order.
    ledger.sort();
    ledger
}

/// The multiset difference of `before` relative to `after` — the entries
/// present in `before` but not in `after`, **preserving multiplicity**.
///
/// Both inputs are already sorted, so a single linear two-pointer scan is
/// enough. **Both pointers must be able to advance independently**:
/// advancing `after` only on a match would misclassify other entries that
/// sort earlier in `after` as non-matches.
fn ledger_difference(before: &StyleLedger, after: &StyleLedger) -> StyleLedger {
    let mut removed = Vec::new();
    let mut left = 0;
    let mut right = 0;
    while left < before.len() {
        match after.get(right) {
            Some(candidate) if *candidate < before[left] => right += 1,
            Some(candidate) if *candidate == before[left] => {
                left += 1;
                right += 1;
            }
            _ => {
                removed.push(before[left].clone());
                left += 1;
            }
        }
    }
    removed
}

/// The quantity compared during the cross-check: **the number of distinct
/// `(family, name)` keys that disappeared entirely**.
///
/// `StyleDb.auto_content` is a `BTreeMap<(family, name), _>` where a later
/// write overwrites an earlier one, so `stats.autoContentStyles` counts
/// **distinct keys**. Comparing that against the multiset's raw entry count
/// would turn "every duplicate-keyed unreferenced definition was correctly
/// deleted" into a false positive failure.
fn vanished_key_count(before: &StyleLedger, after: &StyleLedger) -> usize {
    let survivors: BTreeSet<&StyleIdentity> = after.iter().map(|(key, _)| key).collect();
    before
        .iter()
        .map(|(key, _)| key)
        .filter(|key| !survivors.contains(*key))
        .collect::<BTreeSet<_>>()
        .len()
}

/// The **source-side** projection: a failure here means the source uses a
/// construction the projection does not support — a **capability boundary**,
/// not a bug.
///
/// An earlier version surfaced the swallowed projection code via `cause`, so
/// callers could tell "your document uses an unimplemented inheritance
/// source / unclassified reference" apart from "the engine is broken". That
/// distinction is now carried by three separate **public codes** instead:
/// `REPAIR_PRECONDITION_UNSUPPORTED` (a declared rejection),
/// `REPAIR_PRESERVATION_VIOLATION` (an engine contract violation), and
/// `TOOL_INTERNAL_FAILURE` (the engine is genuinely broken). Which specific
/// construction triggered it is now carried by a static `error.message` per
/// cause instead. The core layer still keeps the code and detail
/// internally; they just no longer surface to the protocol layer.
fn projection_of_source(
    content: &[u8],
    styles: &[u8],
    control: &ExecutionControl,
) -> Result<DocumentProjection> {
    remap_projection_failure(
        project_text_document(content, styles, control),
        "REPAIR_POSTCONDITION_PROJECTION_FAILED",
    )
}

/// The **output-side** projection: a failure here means the document the
/// engine itself just produced cannot be projected — a **defect**, not a
/// capability boundary.
///
/// The two sides used to share the same wrapper and produce an **identical**
/// cause, so a message like "the source contains…" could be emitted for an
/// output-side failure — which is simply false, since it is a statement
/// about the source. Splitting the two sides onto separate internal codes
/// means the output side now falls back to a generic message instead. That
/// internal code is **not part of the public spec and never surfaces to the
/// protocol layer** — it only decides which message gets picked.
fn projection_of_rewritten(
    content: &[u8],
    styles: &[u8],
    control: &ExecutionControl,
) -> Result<DocumentProjection> {
    remap_projection_failure(
        project_text_document(content, styles, control),
        "REPAIR_POSTCONDITION_OUTPUT_PROJECTION_FAILED",
    )
}

/// **The source/output distinction is decided in exactly one place.**
///
/// Both `verify_*_postconditions` functions get their before/after
/// projections through this function, making "which side uses which
/// wrapper" a single decision point — otherwise every new repair operation
/// would be one more chance to get it wrong, and getting it wrong here means
/// an output-side defect ends up wearing a source-side cause.
fn projections_of(
    original_content: &[u8],
    rewritten_content: &[u8],
    styles: &[u8],
    control: &ExecutionControl,
) -> Result<(DocumentProjection, DocumentProjection)> {
    control.check()?;
    let before = projection_of_source(original_content, styles, control)?;
    control.check()?;
    let after = projection_of_rewritten(rewritten_content, styles, control)?;
    Ok((before, after))
}

/// **Control/resource-class core codes are returned unchanged, without the
/// wrapper.**
///
/// A remapped code starts with `REPAIR_` and would otherwise be picked up
/// by the catch-all branch of `repair_failure()` and turned into
/// `REPAIR_PRECONDITION_UNSUPPORTED` (an `operation`-class rejection).
/// Cancellation and timeout **are not statements about the document's
/// content at all**, and the `XML_LIMIT_*` family is already classified as
/// a resource condition — all three map to a `RESOURCE_*` code.
///
/// **Both sides are handled the same way here**: the source/output
/// distinction elsewhere exists so that "the source contains…" cannot leak
/// onto an output-side failure, but a resource boundary is not a statement
/// about the source on either side, so the distinction does not matter
/// here.
///
/// The XML **format** family (`XML_MALFORMED` and similar) is **not**
/// included in this pass-through — its existing public code and message are
/// accurate, so it keeps going through the remapping.
fn remap_projection_failure(
    result: Result<DocumentProjection>,
    code: &'static str,
) -> Result<DocumentProjection> {
    result.map_err(|error| {
        if classify_resource_code(error.diagnostic().code.as_str()).is_some() {
            return error;
        }
        let source = error.into_diagnostic();
        let detail = match source.detail {
            Some(inner) => format!("{}:{inner}", source.code),
            None => source.code,
        };
        PackageError::new(Diagnostic::error(code).detail(detail))
    })
}
/// Whole-tree syntactic comparison **across two separate trees** (as
/// opposed to comparing a tree with itself).
///
/// This is **exhaustive** over every parsed-tree value that `xot` can
/// represent (there are exactly seven value-type variants): `descendants()`
/// walks Document / Element / Text / Comment / PI, and attributes and
/// namespace declarations are compared separately via the element
/// accessors.
///
/// **Not compared** (these are lexical-layer details, not gaps in the node
/// model): an element's lexical prefix, attribute write order, namespace
/// declaration order, self-closing/CDATA/quote style, and the XML
/// declaration.
///
/// # Every name is compared as a string
///
/// `NameId`/`PrefixId`/`NamespaceId` are all **indices into an arena** and
/// are only meaningful within the `Xot` they belong to; two different
/// `Xot`s can intern the same name to different ids.
/// **A processing instruction's `target()` is also a `NameId`** — an
/// earlier prototype missed this, because it tested by parsing the same
/// bytes twice, so both trees happened to intern names in the same order
/// and the bug never showed up. In production, `delete` removes an earlier
/// subtree that may contain a unique name, so the intern order on the two
/// sides genuinely can differ. This is pinned down by the
/// `cross_instance_intern_order_shift_does_not_affect_verdict` test.
fn trees_equal(
    left: &Xot,
    left_root: Node,
    right: &Xot,
    right_root: Node,
    control: &ExecutionControl,
) -> Result<bool> {
    // Streaming — the two node sequences are not collected into
    // `Vec<Node>` up front.
    let mut left_nodes = left.descendants(left_root);
    let mut right_nodes = right.descendants(right_root);
    let mut seen: u32 = 0;
    loop {
        seen = seen.wrapping_add(1);
        if seen.is_multiple_of(4096) {
            control.check()?;
        }
        match (left_nodes.next(), right_nodes.next()) {
            (None, None) => return Ok(true),
            (Some(a), Some(b)) => {
                if !node_equal(left, a, right, b) {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
}

fn node_equal(left: &Xot, a: Node, right: &Xot, b: Node) -> bool {
    match (left.value(a), right.value(b)) {
        (Value::Element(_), Value::Element(_)) => {
            let (Some(ea), Some(eb)) = (left.element(a), right.element(b)) else {
                return false;
            };
            left.name_ns_str(ea.name()) == right.name_ns_str(eb.name())
                && attribute_view(left, a) == attribute_view(right, b)
                && namespace_view(left, a) == namespace_view(right, b)
        }
        (Value::Text(x), Value::Text(y)) => x.get() == y.get(),
        (Value::Comment(x), Value::Comment(y)) => x.get() == y.get(),
        (Value::ProcessingInstruction(x), Value::ProcessingInstruction(y)) => {
            // target is a NameId — it must be compared as a string.
            left.name_ns_str(x.target()) == right.name_ns_str(y.target()) && x.data() == y.data()
        }
        (Value::Document, Value::Document) => true,
        _ => false,
    }
}

/// A sorted `(namespace, local, value)` view — avoids a linear `find` per
/// key, which would be quadratic in the worst case for a single element.
fn attribute_view(xot: &Xot, node: Node) -> Vec<(&str, &str, &str)> {
    let mut view: Vec<(&str, &str, &str)> = xot
        .attributes(node)
        .iter()
        .map(|(name, value)| {
            let (local, namespace) = xot.name_ns_str(name);
            (namespace, local, value.as_str())
        })
        .collect();
    view.sort_unstable();
    view
}

fn namespace_view(xot: &Xot, node: Node) -> Vec<(&str, &str)> {
    let mut view: Vec<(&str, &str)> = xot
        .namespaces(node)
        .iter()
        .map(|(prefix, namespace)| (xot.prefix_str(prefix), xot.namespace_str(*namespace)))
        .collect();
    view.sort_unstable();
    view
}

/// First step of postcondition verification for `delete`: apply the
/// declared change to the input tree **in place**.
///
/// **Takes an already-computed selection** rather than recomputing it.
/// **Must be called after `P-3`** — `P-3` needs the unmodified input
/// ledger and selector.
fn reconstruct_delete(xot: &mut Xot, doomed: Vec<Node>) -> Result<()> {
    for node in doomed {
        xot.remove(node)
            .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
    }
    Ok(())
}

/// First step of postcondition verification for `converge`: same idea as
/// above.
///
/// **Takes the already-computed groups** rather than recomputing them —
/// once `converge` has rewritten the users, `duplicate_groups()`'s
/// eligibility condition ("at least two members each have a user") can
/// change. **Must be called after `Q-5`**.
fn reconstruct_converge(
    xot: &mut Xot,
    document: Node,
    family: StyleFamily,
    groups: &[DuplicateGroup],
) {
    let mut rename: BTreeMap<String, String> = BTreeMap::new();
    for group in groups {
        for member in &group.non_canonical {
            rename.insert(member.clone(), group.canonical.clone());
        }
    }
    let carriers = family.carriers();
    let targets: Vec<(Node, String, &'static str, &'static str)> = xot
        .descendants(document)
        .filter_map(|node| {
            carriers.chunks_exact(2).find_map(|carrier| {
                let (element_namespace, element_local) = carrier[0];
                let (attribute_namespace, attribute_local) = carrier[1];
                if !is_element(xot, node, element_namespace, element_local) {
                    return None;
                }
                attribute(xot, node, attribute_namespace, attribute_local)
                    .and_then(|name| rename.get(name))
                    .map(|canonical| {
                        (
                            node,
                            canonical.clone(),
                            attribute_namespace,
                            attribute_local,
                        )
                    })
            })
        })
        .collect();
    for (node, canonical, attribute_namespace, attribute_local) in targets {
        let namespace = xot.add_namespace(attribute_namespace);
        let style_name = xot.add_name_ns(attribute_local, namespace);
        xot.attributes_mut(node).insert(style_name, canonical);
    }
}

/// Postconditions `P-1`/`P-2`/`P-3`, and `Q-1`-`Q-5` for `converge`.
///
/// `Q-3` + `Q-4` + `Q-5` are **purely syntactic** (no projection involved):
/// together they characterize the difference between output and input as
/// "some `text:style-name` values changed from a group member's name to
/// that group's canonical name" — the load-bearing argument for this
/// operation's safety rests on these three. `Q-1`/`Q-2` are a second,
/// semantic-layer confirmation.
fn verify_converge_postconditions(
    original_content: &[u8],
    styles: &[u8],
    rewritten_content: &[u8],
    family: StyleFamily,
    control: &ExecutionControl,
) -> Result<()> {
    // The production wrapper is the single place where the selection is
    // actually computed. The inner function takes the selection function
    // as a parameter instead of computing it itself, so a test can inject
    // the failure mode "the executor and the verifier share the same wrong
    // selection" — without leaving behind any test-only symbol, since
    // tests and production wiring go through the same code path.
    verify_converge_postconditions_with_selection(
        original_content,
        styles,
        rewritten_content,
        family,
        control,
        duplicate_groups,
    )
}

fn verify_converge_postconditions_with_selection(
    original_content: &[u8],
    styles: &[u8],
    rewritten_content: &[u8],
    family: StyleFamily,
    control: &ExecutionControl,
    select: impl Fn(&Xot, Node, StyleFamily) -> Vec<DuplicateGroup>,
) -> Result<()> {
    let (original_xot, original_document) = parse(original_content, control)?;
    let (new_xot, new_document) = parse(rewritten_content, control)?;

    // Q-3: style definitions are untouched byte-for-byte (no additions, no
    // deletions, no modifications).
    // **The scope of this guarantee** is the direct child definitions of
    // every `office:automatic-styles` container; definition subtrees
    // outside that scope are not covered by this guarantee — see
    // `automatic_style_ledger()`.
    if automatic_style_ledger(&original_xot, original_document)
        != automatic_style_ledger(&new_xot, new_document)
    {
        return Err(repair_error("REPAIR_POSTCONDITION_STYLE_MODIFIED"));
    }

    // Q-4/Q-5: walk both trees node by node in parallel; every difference
    // found must be "a group member's name changed to that group's
    // canonical name".
    // **The selection is computed only once**, via the `select` function
    // passed in by the wrapper.
    let groups = select(&original_xot, original_document, family);
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    for group in &groups {
        for member in &group.non_canonical {
            expected.insert(member.clone(), group.canonical.clone());
        }
    }
    let before_nodes: Vec<Node> = original_xot.descendants(original_document).collect();
    let after_nodes: Vec<Node> = new_xot.descendants(new_document).collect();
    if before_nodes.len() != after_nodes.len() {
        return Err(repair_error("REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"));
    }
    let carriers = family.carriers();
    // `Q-7`'s input comes from what is **observed during this same walk**,
    // not from `groups`.
    let mut substitutions: BTreeSet<(String, String)> = BTreeSet::new();
    for (before, after) in before_nodes.iter().zip(after_nodes.iter()) {
        let before_attributes = attribute_map(&original_xot, *before);
        let after_attributes = attribute_map(&new_xot, *after);
        if before_attributes.len() != after_attributes.len() {
            return Err(repair_error("REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"));
        }
        let is_carrier = carriers.chunks_exact(2).find(|carrier| {
            let (element_namespace, element_local) = carrier[0];
            is_element(&original_xot, *before, element_namespace, element_local)
        });
        for (key, before_value) in &before_attributes {
            let Some(after_value) = after_attributes.get(key) else {
                return Err(repair_error("REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"));
            };
            if before_value == after_value {
                continue;
            }
            // Q-4: only the target carrier's text:style-name may change,
            // and its **old value** must be a non-canonical member of some
            // eligible group — otherwise a node that should not have
            // changed was changed.
            let is_visible_carrier = is_carrier.is_some_and(|carrier| {
                let (attribute_namespace, attribute_local) = carrier[1];
                key == &format!("{attribute_namespace}:{attribute_local}")
            });
            if !is_visible_carrier {
                return Err(repair_error("REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"));
            }
            let Some(canonical) = expected.get(before_value) else {
                return Err(repair_error("REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"));
            };
            // Q-5: the new value must be exactly the canonical name of the
            // group that the old value belonged to.
            if canonical != after_value {
                return Err(repair_error(
                    "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_MISMATCH",
                ));
            }
            substitutions.insert((before_value.clone(), after_value.clone()));
        }
    }

    // Q-1/Q-2: a second, semantic-layer confirmation, on a code path
    // independent of the syntactic checks above.
    let (before, after) = projections_of(original_content, rewritten_content, styles, control)?;
    if before.stats.unresolved_style_refs != after.stats.unresolved_style_refs {
        return Err(repair_error("REPAIR_POSTCONDITION_DANGLING_REFERENCE"));
    }
    // Convergence changes provenance (the `style` field) but must not
    // change any property **value**, so only `(propertyKey, value)` is
    // compared here.
    let values = |nodes: &[crate::projection::ProjectionNode]| -> Vec<Vec<(String, String)>> {
        nodes
            .iter()
            .map(|node| {
                node.computed_properties
                    .iter()
                    .map(|property| (property.property_key.clone(), property.value.clone()))
                    .collect()
            })
            .collect()
    };
    if before.stats.node_count != after.stats.node_count
        || values(&before.nodes) != values(&after.nodes)
    {
        return Err(repair_error("REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"));
    }
    // Q-6: rebuild the declared difference set by re-applying the
    // recorded change and comparing.
    //
    // Ordered **after** `Q-4`/`Q-5` — those need to compare the **original
    // carrier attribute values** node by node, and an in-place mutation
    // would destroy their input. Note `Q-3` is unaffected (it only
    // compares automatic-style definitions, and this reconstruction does
    // not touch definitions), so `Q-3` is not the reason for this
    // ordering requirement.
    //
    // `projections_of()` above reads bytes rather than the tree, so it is
    // unaffected by the in-place mutation.
    let mut original_xot = original_xot;
    reconstruct_converge(&mut original_xot, original_document, family, &groups);
    if !trees_equal(
        &original_xot,
        original_document,
        &new_xot,
        new_document,
        control,
    )? {
        return Err(repair_error("REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"));
    }

    // `Q-7`: an independent check of the soundness of the selection.
    //
    // `substitutions` comes from what `Q-4`/`Q-5` **observed**, not from
    // `groups` — that is what makes it independent of the bucketing logic.
    // The comparison walks the tree directly, without going through
    // `canonical_subtree()`.
    //
    // **Precondition**: `Q-3` has already passed (output definitions are
    // equivalent to input definitions), so looking up definitions in the
    // output tree means the same thing as when the selector grouped them.
    // This ordering cannot be swapped.
    for (from, to) in &substitutions {
        let (Some(old_definition), Some(new_definition)) = (
            unique_definition(&new_xot, new_document, family, from),
            unique_definition(&new_xot, new_document, family, to),
        ) else {
            // Missing, or **not unique** — the latter is the exactly-one
            // arm of the lookup.
            return Err(repair_error_with_detail(
                "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_NOT_EQUIVALENT",
                format!("{from}#ambiguous-definition"),
            ));
        };
        if !definitions_equivalent(&new_xot, old_definition, new_definition, control)? {
            return Err(repair_error_with_detail(
                "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_NOT_EQUIVALENT",
                format!("{from}->{to}"),
            ));
        }
    }

    Ok(())
}

/// A node's attribute table (`namespace:local` -> value), used for the
/// Q-4/Q-5 parallel comparison.
fn attribute_map(xot: &Xot, node: Node) -> BTreeMap<String, String> {
    xot.attributes(node)
        .iter()
        .map(|(name, value)| {
            let (local, namespace) = xot.name_ns_str(name);
            (format!("{namespace}:{local}"), value.clone())
        })
        .collect()
}

fn verify_delete_postconditions(
    original_content: &[u8],
    styles: &[u8],
    rewritten_content: &[u8],
    family: StyleFamily,
    control: &ExecutionControl,
) -> Result<()> {
    // See the equivalent comment on `verify_converge_postconditions`.
    verify_delete_postconditions_with_selection(
        original_content,
        styles,
        rewritten_content,
        family,
        control,
        unreferenced_automatic_styles,
    )
}

fn verify_delete_postconditions_with_selection(
    original_content: &[u8],
    styles: &[u8],
    rewritten_content: &[u8],
    family: StyleFamily,
    control: &ExecutionControl,
    select: impl Fn(&Xot, Node, StyleFamily) -> Vec<Node>,
) -> Result<()> {
    let (before, after) = projections_of(original_content, rewritten_content, styles, control)?;

    // P-1: the number of dangling style references resolved by the
    // projection must not increase (this check shares no code with the
    // conservative reference scan used elsewhere).
    if before.stats.unresolved_style_refs != after.stats.unresolved_style_refs {
        return Err(repair_error("REPAIR_POSTCONDITION_DANGLING_REFERENCE"));
    }

    // P-2: zero change in computed style (compared field by field).
    if before.nodes != after.nodes {
        return Err(repair_error("REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"));
    }
    let unchanged = before.stats.node_count == after.stats.node_count
        && before.stats.common_styles == after.stats.common_styles
        && before.stats.default_styles == after.stats.default_styles
        && before.stats.skipped_master_styles == after.stats.skipped_master_styles
        && before.stats.style_cycles == after.stats.style_cycles;
    if !unchanged {
        return Err(repair_error("REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"));
    }
    // `skippedUnmappedProperties` is summed **per style** (auto ∪ common ∪
    // defaults), so it behaves like `autoContentStyles`: deleting styles
    // necessarily decreases it, so equality cannot be required — only that
    // it does not increase. `P-3` guarantees that every kept style is
    // unchanged, so any decrease can only come from deleted styles.
    if after.stats.skipped_unmapped_properties > before.stats.skipped_unmapped_properties {
        return Err(repair_error("REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"));
    }

    // P-3: deletion only, no modification — every kept style is unchanged,
    // and the difference set is exactly the styles judged unreferenced.
    let (original_xot, original_document) = parse(original_content, control)?;
    let (new_xot, new_document) = parse(rewritten_content, control)?;
    let original_ledger = automatic_style_ledger(&original_xot, original_document);
    let new_ledger = automatic_style_ledger(&new_xot, new_document);

    // "Every kept style is unchanged" means the output ledger is a
    // multiset subset of the input ledger (up to canonical equality).
    // Equivalently: an (identity, canonical) pair in the output that is
    // not in the input means a definition was modified.
    if !ledger_difference(&new_ledger, &original_ledger).is_empty() {
        return Err(repair_error("REPAIR_POSTCONDITION_STYLE_MODIFIED"));
    }

    // "The set of deletions is exactly the unreferenced candidates" —
    // identities are compared **with multiplicity preserved**.
    let mut deleted: Vec<StyleIdentity> = ledger_difference(&original_ledger, &new_ledger)
        .into_iter()
        .map(|(identity, _)| identity)
        .collect();
    deleted.sort();
    // The selection is computed only once; `P-3`'s expected set and
    // `P-4`'s reconstruction both reuse it (reconstruction **takes** the
    // already-computed selection rather than recomputing it).
    let doomed = select(&original_xot, original_document, family);
    let mut expected: Vec<StyleIdentity> = doomed
        .iter()
        .copied()
        .filter_map(|node| {
            attribute(&original_xot, node, STYLE_NAMESPACE, "name").map(|name| {
                (
                    attribute(&original_xot, node, STYLE_NAMESPACE, "family").map(str::to_owned),
                    name.to_owned(),
                )
            })
        })
        .collect();
    expected.sort();
    if deleted != expected {
        return Err(repair_error("REPAIR_POSTCONDITION_DELETION_SET_MISMATCH"));
    }

    // Cross-check: `autoContentStyles` must decrease by exactly the number
    // of **distinct keys that disappeared entirely** (comparing it against
    // the multiset's raw entry count would mint a new false positive).
    let vanished = vanished_key_count(&original_ledger, &new_ledger);
    if before.stats.auto_content_styles != after.stats.auto_content_styles.saturating_add(vanished)
    {
        return Err(repair_error("REPAIR_POSTCONDITION_DELETION_SET_MISMATCH"));
    }

    // P-4: **rebuild the declared difference set**.
    //
    // This runs **after** `P-3`, which needs the unmodified input ledger and
    // selection. `projections_of()` above reads bytes rather than the tree,
    // so it is unaffected by the in-place mutation that follows.
    //
    // **This check cannot catch an error in the selection itself** (the
    // reconstruction and the executor share the same `doomed` set). It only
    // catches the executor deviating from what it declared. Selection
    // soundness gets a **partial, independent** backstop from `P-1`/`P-2` —
    // it is **not a complete selection oracle**; the domain those two don't
    // cover is a separate, tracked limitation.
    let mut original_xot = original_xot;
    reconstruct_delete(&mut original_xot, doomed)?;
    if !trees_equal(
        &original_xot,
        original_document,
        &new_xot,
        new_document,
        control,
    )? {
        return Err(repair_error("REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"));
    }

    // `P-5`: an **independent check on the soundness of the selection**.
    //
    // Every check above assumes **the same selection result**, so "the
    // wrong things were selected for deletion" would slip past all of them
    // identically. This check instead asks about the **output**: do any of
    // the deleted names still appear at a reference address the schema
    // classifies as such.
    //
    // Scans the **output** tree (`new_xot`), so it is unaffected by the
    // in-place mutation above.
    let deleted_names: BTreeSet<&str> = deleted.iter().map(|(_, name)| name.as_str()).collect();
    if let Some(locator) =
        deleted_styles_still_referenced(&new_xot, new_document, &deleted_names, control)?
    {
        return Err(repair_error_with_detail(
            "REPAIR_POSTCONDITION_DANGLING_REFERENCE",
            locator,
        ));
    }

    Ok(())
}

// ============================================================================
// `G7` prototype (a test-build-only slot).
//
// Every rule in this section comes from a settled specification, not from a
// decision made by this implementation. Any discrepancy from that
// specification must be recorded as a named correction, never silently
// absorbed.
// ============================================================================

/// Fence clause 3: candidates with **at least one reference**. The
/// reference corpus is `styles.xml` + `content.xml` + every other
/// well-formed XML entry in the package.
fn referenced_converted_named_styles(
    styles_xot: &Xot,
    styles_document: Node,
    content_xml: &[u8],
    extra: &crate::package_update::ExtraParts,
    control: &ExecutionControl,
) -> Result<Vec<(Node, String)>> {
    let candidates = converted_named_style_candidates(styles_xot, styles_document);
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let declarations: Vec<Node> = candidates.iter().map(|(node, _)| *node).collect();
    let mut referenced = conservative_tokens(styles_xot, styles_document, &declarations);

    let empty: [Node; 0] = [];
    let (content_xot, content_document) = parse(content_xml, control)?;
    referenced.extend(conservative_tokens(&content_xot, content_document, &empty));

    for (part, payload) in &extra.declared_xml {
        control.check()?;
        let bytes = payload
            .as_ref()
            .map_err(|reason| declared_xml_payload_failure(part, *reason))?;
        let (xot, document) =
            parse(bytes, control).map_err(|error| declared_xml_parse_failure(part, error))?;
        referenced.extend(conservative_tokens(&xot, document, &empty));
    }
    for bytes in &extra.undeclared {
        control.check()?;
        match parse(bytes, control) {
            Ok((xot, document)) => {
                referenced.extend(conservative_tokens(&xot, document, &empty));
            }
            Err(error) => undeclared_part_failure(error, control)?,
        }
    }

    Ok(candidates
        .into_iter()
        .filter(|(_, name)| referenced.contains(name))
        .collect())
}

/// Precondition `P1`: for every `old(T)`, it is declared by only **one
/// element** in this package.
///
/// "Declared" means any element carries a `style:name` attribute whose
/// value equals that name. An earlier version of this check quantified
/// over (QName, family) pairs instead; that was not sufficient, since pair
/// uniqueness does not imply declaration uniqueness.
fn check_rename_p1(
    styles_xot: &Xot,
    styles_document: Node,
    content_xml: &[u8],
    extra: &crate::package_update::ExtraParts,
    targets: &[(Node, String)],
    control: &ExecutionControl,
) -> Result<()> {
    if targets.is_empty() {
        return Ok(());
    }
    let names: BTreeSet<&str> = targets.iter().map(|(_, name)| name.as_str()).collect();
    let mut counts: BTreeMap<&str, usize> = names.iter().map(|name| (*name, 0usize)).collect();

    let tally = |xot: &Xot, document: Node, counts: &mut BTreeMap<&str, usize>| {
        for node in xot.descendants(document) {
            if let Some(value) = attribute(xot, node, STYLE_NAMESPACE, "name")
                && let Some(slot) = counts.get_mut(value)
            {
                *slot += 1;
            }
        }
    };
    tally(styles_xot, styles_document, &mut counts);
    let (content_xot, content_document) = parse(content_xml, control)?;
    tally(&content_xot, content_document, &mut counts);
    for (part, payload) in &extra.declared_xml {
        control.check()?;
        let bytes = payload
            .as_ref()
            .map_err(|reason| declared_xml_payload_failure(part, *reason))?;
        let (xot, document) =
            parse(bytes, control).map_err(|error| declared_xml_parse_failure(part, error))?;
        tally(&xot, document, &mut counts);
    }

    if let Some((name, _)) = counts.iter().find(|(_, count)| **count > 1) {
        return Err(repair_error_with_detail(
            "REPAIR_RENAME_AMBIGUOUS_DECLARATION",
            (*name).to_owned(),
        ));
    }
    Ok(())
}

/// Precondition `P2'`.
///
/// Let `C` be the set of `style:name` values that satisfy fence clauses 1
/// and 2 once `styles.xml` has parsed successfully — these are the
/// declaration-side candidates; references are not checked here. For every
/// zip entry other than `styles.xml`/`content.xml` whose payload can be
/// read, reject if its bytes contain the UTF-8 encoding of any value in
/// `C`. An entry whose payload cannot be read is handled by the existing
/// document-corpus arms, unchanged by this operation.
fn check_rename_p2_prime(
    styles_xot: &Xot,
    styles_document: Node,
    extra: &crate::package_update::ExtraParts,
    control: &ExecutionControl,
) -> Result<()> {
    let candidates = converted_named_style_candidates(styles_xot, styles_document);
    if candidates.is_empty() {
        return Ok(());
    }
    let needles: Vec<Vec<u8>> = candidates
        .iter()
        .map(|(_, name)| name.as_bytes().to_vec())
        .collect();

    let scan = |bytes: &[u8]| -> Option<usize> {
        needles
            .iter()
            .position(|needle| byte_subslice_contains(bytes, needle))
    };
    for (part, payload) in &extra.declared_xml {
        control.check()?;
        // An entry whose payload cannot be read is outside the scope of
        // this check — handled by the existing document-corpus arm.
        let Ok(bytes) = payload else { continue };
        if let Some(index) = scan(bytes) {
            return Err(repair_error_with_detail(
                "REPAIR_RENAME_NAME_OUTSIDE_DECLARED_PARTS",
                format!("{part}:{}", candidates[index].1),
            ));
        }
    }
    for bytes in &extra.undeclared {
        control.check()?;
        if let Some(index) = scan(bytes) {
            return Err(repair_error_with_detail(
                "REPAIR_RENAME_NAME_OUTSIDE_DECLARED_PARTS",
                candidates[index].1.clone(),
            ));
        }
    }
    Ok(())
}

/// Postcondition for the `G7` prototype.
///
/// **Recomputes everything from scratch rather than trusting the execution
/// path** (the same "rebuild the whole tree and compare byte-for-byte"
/// approach used elsewhere): re-runs target selection, `P1`/`P2'`, the
/// naming scheme, and the (a)(b)(c) substitutions from the **input**, then
/// compares the result to the actual output byte-for-byte.
///
/// One requirement of the specification — that each `new(T)` equals the
/// value recomputed from the input by the predicate used elsewhere — is
/// **fully subsumed** by recomputing the whole tree, since that already
/// recomputes the new names too. This prototype does not attempt to
/// resolve that redundancy on its own; it is recorded as a named
/// discrepancy for review.
fn verify_rename_postconditions(
    original_content: &[u8],
    original_styles: &[u8],
    extra: &crate::package_update::ExtraParts,
    execution: &RepairExecution,
    control: &ExecutionControl,
) -> Result<()> {
    // Postcondition 1: the declared-parts set is exactly the two parts,
    // and the rewrite table does not escape it.
    let declared: BTreeSet<&str> = execution
        .declared_parts
        .iter()
        .map(String::as_str)
        .collect();
    if declared != BTreeSet::from(["styles.xml", "content.xml"]) {
        return Err(repair_error("REPAIR_POSTCONDITION_FAILED"));
    }
    for (name, _) in &execution.rewritten {
        if !declared.contains(name.as_str()) {
            return Err(repair_error("REPAIR_POSTCONDITION_FAILED"));
        }
    }

    // Postcondition 2: recompute from the input and compare byte-for-byte.
    // (A third original postcondition was dropped as redundant with this
    // one.)
    let (mut styles_xot, styles_document) = parse(original_styles, control)?;
    check_rename_p2_prime(&styles_xot, styles_document, extra, control)?;
    let targets = referenced_converted_named_styles(
        &styles_xot,
        styles_document,
        original_content,
        extra,
        control,
    )?;
    check_rename_p1(
        &styles_xot,
        styles_document,
        original_content,
        extra,
        &targets,
        control,
    )?;
    let occupied =
        rename_occupied_initial(&styles_xot, styles_document, original_content, control)?;
    let plan = assign_renamed_names(&styles_xot, &targets, &occupied);
    let mapping: BTreeMap<String, String> = plan
        .iter()
        .map(|(_, old, new)| (old.clone(), new.clone()))
        .collect();

    // Postcondition 3: recompute the response's (old name -> new name)
    // pairs, keyed by declaration site, and compare once.
    let expected_renamed: Vec<RenamedStyle> = plan
        .iter()
        .map(|(node, old, new)| RenamedStyle {
            site: declaration_site_key(&styles_xot, styles_document, *node),
            old_name: old.clone(),
            new_name: new.clone(),
        })
        .collect();
    if execution.renamed != expected_renamed {
        return Err(repair_error_with_detail(
            "REPAIR_POSTCONDITION_FAILED",
            "renamed".to_owned(),
        ));
    }

    rewrite_renamed_part(
        &mut styles_xot,
        styles_document,
        "styles.xml",
        &plan,
        &mapping,
    )?;
    let expected_styles = serialize(&styles_xot, styles_document, control)?;
    let (mut content_xot, content_document) = parse(original_content, control)?;
    rewrite_renamed_part(
        &mut content_xot,
        content_document,
        "content.xml",
        &[],
        &mapping,
    )?;
    let expected_content = serialize(&content_xot, content_document, control)?;

    for (part, expected) in [
        ("styles.xml", &expected_styles),
        ("content.xml", &expected_content),
    ] {
        let actual = execution
            .rewritten
            .iter()
            .find(|(name, _)| name == part)
            .map(|(_, bytes)| bytes.as_slice())
            .ok_or_else(|| repair_error("REPAIR_POSTCONDITION_INPUT_MISSING"))?;
        if actual != expected.as_slice() {
            return Err(repair_error_with_detail(
                "REPAIR_POSTCONDITION_FAILED",
                part.to_owned(),
            ));
        }
    }
    Ok(())
}

/// A declaration-site key: part, element QName, `style:family`, and
/// document order.
///
/// Document order is the element's position among the children of
/// `office:styles` — `P1` guarantees the old name is unique, so this key is
/// pairwise distinct within a single execution.
fn declaration_site_key(xot: &Xot, styles_document: Node, node: Node) -> String {
    let (local, namespace) = xot
        .element(node)
        .map(|element| xot.name_ns_str(element.name()))
        .unwrap_or(("", ""));
    let family = attribute(xot, node, STYLE_NAMESPACE, "family").unwrap_or("");
    let index = xot
        .descendants(styles_document)
        .find(|candidate| is_element(xot, *candidate, OFFICE_NAMESPACE, "styles"))
        .and_then(|container| xot.children(container).position(|child| child == node))
        .unwrap_or(usize::MAX);
    format!("styles.xml|{{{namespace}}}{local}|{family}|{index}")
}

/// The checker's **seven** fingerprint patterns.
///
/// This is a point-in-time snapshot of an external fragmented-style
/// checker's patterns. Its matching semantics (a non-multiline regex
/// search, so `^` anchors only at the start of the string) are recorded
/// alongside it. **If this snapshot goes stale, what becomes unreliable is
/// the claim that a newly generated name will not match the checker — not
/// the correctness of this operation itself.**
fn matches_any_checker_fingerprint(name: &str) -> bool {
    fn all_digits_after(name: &str, prefix: &str) -> bool {
        name.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    }
    name.starts_with("WW_")
        || name.starts_with("WW8Num")
        || all_digits_after(name, "LFO")
        || name == "List_20_Paragraph"
        || all_digits_after(name, "TableCell")
        || all_digits_after(name, "TableRow")
        || all_digits_after(name, "TableColumn")
}

fn is_generated_name_shape(name: &str) -> bool {
    let mut bytes = name.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    bytes.all(|b| b.is_ascii_alphanumeric())
}

/// Implements the naming scheme clause by clause. Returns
/// `(node, old_name, new_name)`; the order is the assignment order.
///
/// **This function makes no independent judgment calls** — the six
/// readable-name conditions, the fallback-counter loop, and the
/// cross-family union that makes up `occupied` are all dictated by the
/// naming scheme, not chosen here.
fn assign_renamed_names(
    styles_xot: &Xot,
    targets: &[(Node, String)],
    occupied_initial: &BTreeSet<String>,
) -> Vec<(Node, String, String)> {
    let mut occupied = occupied_initial.clone();
    let mut counter: u64 = 1;
    let mut plan = Vec::with_capacity(targets.len());
    for (node, old) in targets {
        let display = attribute(styles_xot, *node, STYLE_NAMESPACE, "display-name");
        let readable = display.and_then(|display| {
            if matches_any_checker_fingerprint(display) {
                return None; // condition 2
            }
            let candidate: String = display // condition 3
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect();
            if candidate.is_empty() || !is_generated_name_shape(&candidate) {
                return None; // condition 4
            }
            if matches_any_checker_fingerprint(&candidate) {
                return None; // condition 5
            }
            if occupied.contains(&candidate) {
                return None; // condition 6
            }
            Some(candidate)
        });
        let new = readable.unwrap_or_else(|| {
            // Fallback arm: `while ("ConvertedStyle" + n) ∈ occupied: n += 1`
            loop {
                let candidate = format!("ConvertedStyle{counter}");
                if !occupied.contains(&candidate) {
                    counter += 1;
                    break candidate;
                }
                counter += 1;
            }
        });
        occupied.insert(new.clone());
        plan.push((*node, old.clone(), new));
    }
    plan
}

/// Applies the (a)(b)(c) rewrite, part by part.
///
/// - (a) the target declaration's `style:name` changes from `old(T)` to
///   `new(T)`;
/// - (b) that declaration's `style:display-name` is **removed**;
/// - (c) every attribute classified by `STYLE_REFERENCE_SOURCES` as
///   `NodeRef ∪ Chain ∪ KnownUnread` is rewritten **according to its value
///   shape** — a `list_valued()` attribute is split on whitespace tokens,
///   everything else is compared as a whole value.
///
/// **The value-shape dependency comes from a frozen reference table, not
/// a judgment call made by this implementation**: of the 55 carrier
/// triples in that table, only 6 are list-valued; the other 49 are
/// single-valued (including attributes with no OASIS type, which are
/// compared as a whole value by convention).
fn rewrite_renamed_part(
    xot: &mut Xot,
    document: Node,
    part: &'static str,
    declarations: &[(Node, String, String)],
    mapping: &BTreeMap<String, String>,
) -> Result<()> {
    // (a)(b): only applied to the part where the declaration lives.
    if part == "styles.xml" {
        let style_ns = xot.add_namespace(STYLE_NAMESPACE);
        let name_id = xot.add_name_ns("name", style_ns);
        let display_id = xot.add_name_ns("display-name", style_ns);
        for (node, _old, new) in declarations {
            xot.attributes_mut(*node).insert(name_id, new.clone());
            xot.attributes_mut(*node).remove(display_id);
        }
    }

    // (c): classify carriers; behavior depends on value shape.
    let carriers: BTreeSet<(&str, &str, &str, &str)> = crate::projection::STYLE_REFERENCE_SOURCES
        .iter()
        .filter(|source| {
            source.part == part
                && matches!(
                    source.class,
                    crate::projection::RefClass::NodeRef
                        | crate::projection::RefClass::Chain
                        | crate::projection::RefClass::KnownUnread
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
        .collect();

    let mut edits: Vec<(Node, xot::NameId, String)> = Vec::new();
    for node in xot.descendants(document) {
        let Some(Value::Element(element)) = xot.value(node).into() else {
            continue;
        };
        let (element_local, element_ns) = xot.name_ns_str(element.name());
        for (attribute_id, value) in xot.attributes(node).iter() {
            let (attribute_local, attribute_ns) = xot.name_ns_str(attribute_id);
            let key = (element_ns, element_local, attribute_ns, attribute_local);
            if !carriers.contains(&key) {
                continue;
            }
            let list_valued = crate::projection::list_valued((attribute_ns, attribute_local));
            let rewritten = if list_valued {
                let mut changed = false;
                let joined = value
                    .split_whitespace()
                    .map(|token| match mapping.get(token) {
                        Some(new) => {
                            changed = true;
                            new.as_str()
                        }
                        None => token,
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                changed.then_some(joined)
            } else {
                mapping.get(value).cloned()
            };
            if let Some(rewritten) = rewritten {
                edits.push((node, attribute_id, rewritten));
            }
        }
    }
    for (node, attribute_id, value) in edits {
        xot.attributes_mut(node).insert(attribute_id, value);
    }
    Ok(())
}

/// `occupied₀` = the **cross-family union** of `declared ∪ uiName ∪ dangling`.
fn rename_occupied_initial(
    styles_xot: &Xot,
    styles_document: Node,
    content_xml: &[u8],
    control: &ExecutionControl,
) -> Result<BTreeSet<String>> {
    let mut declared: BTreeSet<String> = BTreeSet::new();
    let mut ui: BTreeSet<String> = BTreeSet::new();
    let mut referenced: BTreeSet<String> = BTreeSet::new();
    let empty: [Node; 0] = [];

    let harvest =
        |xot: &Xot, document: Node, declared: &mut BTreeSet<String>, ui: &mut BTreeSet<String>| {
            for node in xot.descendants(document) {
                if let Some(name) = attribute(xot, node, STYLE_NAMESPACE, "name") {
                    declared.insert(name.to_owned());
                    let shown =
                        attribute(xot, node, STYLE_NAMESPACE, "display-name").unwrap_or(name);
                    ui.insert(shown.to_owned());
                }
            }
        };
    harvest(styles_xot, styles_document, &mut declared, &mut ui);
    referenced.extend(conservative_tokens(styles_xot, styles_document, &empty));
    let (content_xot, content_document) = parse(content_xml, control)?;
    harvest(&content_xot, content_document, &mut declared, &mut ui);
    referenced.extend(conservative_tokens(&content_xot, content_document, &empty));

    let mut occupied = declared.clone();
    occupied.extend(ui);
    occupied.extend(referenced.difference(&declared).cloned()); // dangling
    Ok(occupied)
}

fn byte_subslice_contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Read;
    use std::path::PathBuf;

    use zip::ZipArchive;

    /// Test helper: puts `bytes` into the reference corpus as a part
    /// **declared as XML**.
    ///
    /// A declared-XML entry that fails to parse rejects the whole operation,
    /// so a construction built with this helper exercises the
    /// **claim-bearing** arm, not the no-claim arm for undeclared entries.
    fn extra_with(parts: Vec<Vec<u8>>) -> crate::package_update::ExtraParts {
        crate::package_update::ExtraParts {
            declared_xml: parts
                .into_iter()
                .enumerate()
                .map(|(i, b)| (format!("extra{i}.xml"), Ok(b)))
                .collect(),
            undeclared: Vec::new(),
        }
    }

    fn control() -> ExecutionControl {
        ExecutionControl::new(std::time::Duration::from_secs(30))
    }

    fn fixture_parts(name: &str) -> (Vec<u8>, Vec<u8>) {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("fixtures/styles/corpus")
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

    /// Builds a `content.xml` containing `count` unused paragraph automatic
    /// styles.
    fn content_with_unused(count: usize) -> Vec<u8> {
        let mut styles = String::new();
        for index in 0..count {
            styles.push_str(&format!(
                r#"<style:style style:name="U{index}" style:family="paragraph"><style:paragraph-properties fo:margin-top="0cm"/></style:style>"#
            ));
        }
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"><office:automatic-styles><style:style style:name="P1" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>{styles}</office:automatic-styles><office:body><office:text><text:p text:style-name="P1">內文</text:p></office:text></office:body></office:document-content>"#
        )
        .into_bytes()
    }

    fn drop_op() -> RepairOperation {
        RepairOperation::ExperimentalDropUnusedParagraphStyles {
            sabotage_part: None,
        }
    }

    #[test]
    fn metric_counts_unused_paragraph_automatic_styles() {
        let content = content_with_unused(3);
        assert_eq!(
            measure_repair_metric(
                &drop_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap(),
            3
        );
    }

    #[test]
    fn metric_decreases_after_execution_and_used_styles_are_kept() {
        let content = content_with_unused(3);
        let (_, styles) = fixture_parts("STYLES-ODT-STYLE-CHAIN.odt");
        let execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &drop_op(),
            &control(),
        )
        .unwrap();

        assert_eq!(execution.metric.before, 3);
        assert_eq!(execution.metric.after, 0);
        assert!(
            execution
                .metric
                .direction
                .improved(execution.metric.before, execution.metric.after)
        );
        assert_eq!(execution.declared_parts, vec!["content.xml".to_owned()]);
        assert_eq!(execution.rewritten.len(), 1);

        let rewritten = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(
            rewritten.contains(r#"style:name="P1""#),
            "a style still in use must be kept"
        );
        assert!(
            !rewritten.contains(r#"style:name="U0""#),
            "an unused style must be removed"
        );
    }

    #[test]
    fn metric_does_not_improve_when_nothing_removable() {
        let content = content_with_unused(0);
        let (_, styles) = fixture_parts("STYLES-ODT-STYLE-CHAIN.odt");
        let execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &drop_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(execution.metric.before, 0);
        assert_eq!(execution.metric.after, 0);
        assert!(
            !execution
                .metric
                .direction
                .improved(execution.metric.before, execution.metric.after),
            "an equal value is not an improvement -- running an idempotent repair a second time must report no improvement"
        );
    }

    #[test]
    fn sabotage_rewrites_undeclared_part() {
        let content = content_with_unused(2);
        let (_, styles) = fixture_parts("STYLES-ODT-STYLE-CHAIN.odt");
        let operation = RepairOperation::ExperimentalDropUnusedParagraphStyles {
            sabotage_part: Some("styles.xml".to_owned()),
        };
        let execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &operation,
            &control(),
        )
        .unwrap();
        let rewritten: Vec<&str> = execution
            .rewritten
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(rewritten, vec!["content.xml", "styles.xml"]);
        assert_eq!(
            execution.declared_parts,
            vec!["content.xml".to_owned()],
            "the declared set does not include styles.xml, so G-1 must catch this"
        );
    }

    // ---- delete_unused_automatic_styles ----

    fn delete_op() -> RepairOperation {
        RepairOperation::DeleteUnusedAutomaticStyles {
            style_family: StyleFamily::Paragraph,
        }
    }

    fn delete_text_op() -> RepairOperation {
        RepairOperation::DeleteUnusedAutomaticStyles {
            style_family: StyleFamily::Text,
        }
    }

    /// **Structural pin**: `projections_of()` must feed the **output**
    /// document into `projection_of_rewritten`, not `projection_of_source`.
    ///
    /// Why this test earns its place: protocol-level message tests feed the
    /// core code directly, so if the two sides' projection calls were
    /// swapped back to sharing the source-side wrapper, those tests would
    /// still pass — the very thing that would go unnoticed is "the output
    /// side must not carry the source side's cause".
    ///
    /// This goes through `verify_delete_postconditions`, whose projection
    /// step runs **before** the syntactic check, so a case where the source
    /// projects fine but the output does not can be constructed.
    /// `verify_converge_postconditions`'s own precondition checks run before
    /// its projection step, so the same shape of input would be caught by
    /// the syntax gate first — but both functions share `projections_of()`,
    /// and which side gets fed to which projection call is decided in
    /// exactly one place, so this test covers both code paths at once.
    #[test]
    fn output_side_projection_failure_emits_output_side_core_code() {
        let styles = minimal_styles();
        let original = odt_content(
            &para_style("P1"),
            r#"<text:p text:style-name="P1">內文</text:p>"#,
        );
        // The output is missing `office:text` -- the projection rejects it
        // with `PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED`.
        let rewritten = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:automatic-styles/><office:body/></office:document-content>"#
        )
        .into_bytes();

        // Precondition for the test to be meaningful: the same document,
        // placed at the **source** position, must produce the source-side
        // code -- confirming the two codes really are different.
        let source_side = projection_of_source(&rewritten, &styles, &control()).unwrap_err();
        assert_eq!(
            source_side.diagnostic().code,
            "REPAIR_POSTCONDITION_PROJECTION_FAILED"
        );

        let error = verify_delete_postconditions(
            &original,
            &styles,
            &rewritten,
            StyleFamily::Paragraph,
            &control(),
        )
        .unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_OUTPUT_PROJECTION_FAILED",
            "the output side must emit its own code, or it would inherit the source side's \"the source contains...\" message"
        );
    }

    /// `styles` is the content of `automatic-styles`; `body` is the content
    /// of `office:text`.
    fn odt_content(styles: &str, body: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"><office:automatic-styles>{styles}</office:automatic-styles><office:body><office:text>{body}</office:text></office:body></office:document-content>"#
        )
        .into_bytes()
    }

    fn para_style(name: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="0cm"/></style:style>"#
        )
    }

    fn minimal_styles() -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}"><office:styles/></office:document-styles>"#
        )
        .into_bytes()
    }

    fn text_style(name: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="text"><style:text-properties fo:font-weight="bold"/></style:style>"#
        )
    }

    // ---- parent-chain precondition is family-scoped ----

    /// Builds a `content.xml` where `P1` (paragraph) has its parent pointing
    /// at the **common** style `Standard`, and there is also an automatic
    /// style also named `Standard` (family given by the parameter).
    fn parent_chain_precondition_content(other_family: Option<&str>, other_name: &str) -> Vec<u8> {
        let family_attribute = match other_family {
            Some(family) => format!(r#" style:family="{family}""#),
            None => String::new(),
        };
        let styles = concat!(
            r#"<style:style style:name="P1" style:family="paragraph" style:parent-style-name="Standard">"#,
            r#"<style:paragraph-properties fo:margin-top="1cm"/></style:style>"#,
            r#"<style:style style:name="ORPHAN0" style:family="paragraph">"#,
            r#"<style:paragraph-properties fo:margin-top="0cm"/></style:style>"#,
            r#"<style:style style:name="{name}"{family}>"#,
            r#"<style:text-properties fo:font-weight="bold"/></style:style>"#
        )
        .replace("{name}", other_name)
        .replace("{family}", &family_attribute);
        odt_content(&styles, r#"<text:p text:style-name="P1">x</text:p>"#)
    }

    // ---- clause 10: duplicate definitions sharing the same (family, name) ----

    /// A fixed shape: `paragraph` styles plus a given body.
    fn converge_duplicate_content(styles: &str, body: &str) -> Vec<u8> {
        odt_content(styles, body)
    }

    fn paragraph_style_with_margin(name: &str, margin: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="{margin}"/></style:style>"#
        )
    }

    /// Runs the full execute + postcondition path, returning the internal
    /// error code on failure (`Ok` means it passed all the way through).
    fn run_converge_paragraph_repair(content: &[u8]) -> std::result::Result<(u64, u64), String> {
        let styles = minimal_styles();
        let op = RepairOperation::ConvergeDuplicateAutomaticStyles {
            style_family: StyleFamily::Paragraph,
        };
        let execution = execute_repair_operation(
            content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &op,
            &control(),
        )
        .map_err(|error| error.diagnostic().code.clone())?;
        verify_repair_postconditions(
            &op,
            content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .map_err(|error| error.diagnostic().code.clone())?;
        Ok((execution.metric.before, execution.metric.after))
    }

    /// `D1`: the ambiguous name is the group's **canonical** name (the
    /// rewrite's `to`) => clause 10 rejects it.
    ///
    /// **Red path**: before this check existed, the same input would run
    /// all the way to `Q-7` and only then get caught by
    /// `REPAIR_POSTCONDITION_CONVERGENCE_TARGET_NOT_EQUIVALENT` -- a
    /// postcondition failure surfacing with a generic fallback message where
    /// a precondition should have rejected it up front with a specific one.
    #[test]
    fn clause10_rejects_when_ambiguous_name_is_canonical() {
        let content = converge_duplicate_content(
            &(paragraph_style_with_margin("A", "0cm")
                + &paragraph_style_with_margin("A", "0cm")
                + &paragraph_style_with_margin("B", "0cm")),
            r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#,
        );
        assert_eq!(
            run_converge_paragraph_repair(&content),
            Err("REPAIR_DUPLICATE_STYLE_DEFINITION".to_owned())
        );
    }

    /// `D6`: the ambiguous name is the group's **non-canonical** name (the
    /// rewrite's `from`) => also rejected.
    #[test]
    fn clause10_rejects_when_ambiguous_name_is_non_canonical() {
        let content = converge_duplicate_content(
            &(paragraph_style_with_margin("A", "0cm")
                + &paragraph_style_with_margin("B", "0cm")
                + &paragraph_style_with_margin("B", "0cm")),
            r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#,
        );
        assert_eq!(
            run_converge_paragraph_repair(&content),
            Err("REPAIR_DUPLICATE_STYLE_DEFINITION".to_owned())
        );
    }

    /// `D9`: the ambiguous name only falls into a **non-group bucket** =>
    /// it does not participate in any rewrite => it **must still be
    /// accepted**.
    ///
    /// This is a negative control on how narrowly clause 10's predicate is
    /// scoped. If the predicate were rewritten as "reject whenever there is
    /// any duplicate definition" or "reject whenever the ambiguous name is
    /// in any fingerprint bucket", this test would immediately fail -- which
    /// is exactly why both of those broader wordings were rejected (they
    /// would shrink the acceptance surface).
    #[test]
    fn clause10_accepts_ambiguous_name_not_rewritten_non_group_bucket() {
        let content = converge_duplicate_content(
            &(paragraph_style_with_margin("X", "0cm")
                + &paragraph_style_with_margin("Y", "0cm")
                + &paragraph_style_with_margin("V", "5cm")
                + &paragraph_style_with_margin("W", "5cm")
                + &paragraph_style_with_margin("W", "7cm")),
            r#"<text:p text:style-name="X">x</text:p><text:p text:style-name="Y">y</text:p><text:p text:style-name="W">w</text:p>"#,
        );
        assert_eq!(run_converge_paragraph_repair(&content), Ok((1, 0)));
    }

    /// `D10`: the ambiguous name is an **orphan member** of the group (in
    /// `members` but not in `with_users`) => it does not participate in any
    /// rewrite => it **must still be accepted**.
    ///
    /// If the predicate were rewritten as "reject whenever the ambiguous
    /// name is in a group's `members`", this test would fail.
    #[test]
    fn clause10_accepts_ambiguous_name_not_rewritten_group_orphan_member() {
        let content = converge_duplicate_content(
            &(paragraph_style_with_margin("P", "0cm")
                + &paragraph_style_with_margin("Q", "0cm")
                + &paragraph_style_with_margin("R", "0cm")
                + &paragraph_style_with_margin("R", "9cm")),
            r#"<text:p text:style-name="P">p</text:p><text:p text:style-name="Q">q</text:p>"#,
        );
        assert_eq!(run_converge_paragraph_repair(&content), Ok((1, 0)));
    }

    /// Positive control: no duplicate definitions => behavior is unchanged
    /// from before this check existed.
    #[test]
    fn clause10_behavior_unchanged_when_no_duplicate_definitions() {
        let content = converge_duplicate_content(
            &(paragraph_style_with_margin("A", "0cm") + &paragraph_style_with_margin("B", "0cm")),
            r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#,
        );
        assert_eq!(run_converge_paragraph_repair(&content), Ok((1, 0)));
    }

    /// Clause 10 is **only enforced on the source side**: feeding an
    /// engine's own output back in must not trip it (`Q-3` guarantees
    /// definitions are unchanged, so the multiplicity is the same on both
    /// sides -- this test pins down that the source-side restriction is
    /// actually doing something, not just happening not to fire).
    #[test]
    fn clause10_not_enforced_on_post_rewrite_side() {
        let content = converge_duplicate_content(
            &(paragraph_style_with_margin("A", "0cm")
                + &paragraph_style_with_margin("A", "0cm")
                + &paragraph_style_with_margin("B", "0cm")),
            r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#,
        );
        let (xot, document) = parse(&content, &control()).expect("parse");
        let candidates = converge_candidates(&xot, document, StyleFamily::Paragraph);
        // Source side: rejected.
        assert!(
            check_converge_preconditions(
                &xot,
                document,
                StyleFamily::Paragraph,
                &candidates,
                MetricSide::Source
            )
            .is_err()
        );
        // Rewritten side: same input, same candidate set, clause 10 must not fire.
        assert!(
            check_converge_preconditions(
                &xot,
                document,
                StyleFamily::Paragraph,
                &candidates,
                MetricSide::Rewritten
            )
            .is_ok()
        );
    }

    // ---- the ledger's container domain covers every `office:automatic-styles` ----
    //
    // All of these tests pin down **post-repair** behavior. Construction
    // labels `N1`-`N5` are carried over from an earlier round of test
    // construction; the cross-container unreferenced-style construction used
    // on the `delete` side is unrelated to the `E1`-`E5` labels used
    // elsewhere for single-container duplicate-definition constructions, so
    // to avoid confusion it is always called out here by name as the
    // **cross-container unreferenced construction** rather than reusing an
    // `E`-prefixed label.

    /// A multi-container `content.xml`: each entry in `blocks` produces one
    /// `office:automatic-styles` container, in document order.
    ///
    /// **Why this helper is needed**: `odt_content()` only ever emits a
    /// single container, and a single-container document cannot, by
    /// construction, distinguish between two different container-scanning
    /// widths for the ledger -- so a construction that shows zero difference
    /// under the old, narrower scan is not evidence that either scan width
    /// is unaffected.
    fn multi_container_content(blocks: &[&str], body: &str) -> Vec<u8> {
        let containers: String = blocks
            .iter()
            .map(|block| format!("<office:automatic-styles>{block}</office:automatic-styles>"))
            .collect();
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0">{containers}<office:body><office:text>{body}</office:text></office:body></office:document-content>"#
        )
        .into_bytes()
    }

    /// A nested construction: puts a `text:p` **carrier** inside a
    /// `style:style` definition's own subtree. The executor filters the
    /// whole tree by carrier tag, so it will rewrite this `text:style-name`
    /// too.
    fn nested_carrier_style(name: &str, margin: &str, reference: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="{margin}"/><text:p text:style-name="{reference}">inside-definition</text:p></style:style>"#
        )
    }

    const TWO_PARAGRAPH_AB_BODY: &str =
        r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#;
    const SINGLE_PARAGRAPH_A_BODY: &str = r#"<text:p text:style-name="A">a</text:p>"#;

    /// Runs `delete` through the full execute + postcondition path,
    /// returning `(before, after, output)` or the internal error code.
    fn delete_full_outcome(content: &[u8]) -> std::result::Result<(u64, u64, String), String> {
        let styles = minimal_styles();
        let op = delete_op();
        let execution = execute_repair_operation(
            content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &op,
            &control(),
        )
        .map_err(|error| error.diagnostic().code.clone())?;
        verify_repair_postconditions(
            &op,
            content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .map_err(|error| error.diagnostic().code.clone())?;
        Ok((
            execution.metric.before,
            execution.metric.after,
            String::from_utf8(execution.rewritten[0].1.clone()).unwrap(),
        ))
    }

    /// The ledger must record the definitions of the **second** container,
    /// not just the first.
    ///
    /// This directly pins down the widened container scan -- reverting the
    /// ledger to only look at the first container (e.g. via `.find`) turns
    /// this red. The same test also pins down that the rule for what counts
    /// as a container's collected definitions is unchanged: a definition
    /// nested inside a `style:style` element is not a direct child of the
    /// container, and widening the scan to more containers still does
    /// **not** record it (that gap is orthogonal to how many containers are
    /// scanned, and is handled separately).
    #[test]
    fn ledger_records_direct_child_definitions_in_every_container() {
        let second = format!(
            r#"<style:style style:name="OUTER" style:family="paragraph"><style:style style:name="INNER" style:family="paragraph"/></style:style>{}"#,
            paragraph_style_with_margin("B", "9cm")
        );
        let content = multi_container_content(
            &[&paragraph_style_with_margin("A", "0cm"), &second],
            SINGLE_PARAGRAPH_A_BODY,
        );
        let (xot, document) = parse(&content, &control()).expect("parse");
        let names: Vec<String> = automatic_style_ledger(&xot, document)
            .into_iter()
            .map(|((_, name), _)| name)
            .collect();
        assert_eq!(
            names,
            vec!["A".to_owned(), "B".to_owned(), "OUTER".to_owned()],
            "the second container's direct-child definitions must be recorded; INNER, nested inside a `style:style` element, must not be"
        );
    }

    /// `N1`: a nested carrier inside a definition in the **second**
    /// container, whose reference name (`B`) is in the rename map ⇒ after
    /// the fix, this case is rejected instead of `success`.
    ///
    /// This is the first concretely constructed witness of the underlying
    /// bug: before the fix, both `plan` and `commit` reported `success`
    /// while this definition's `text:style-name` was silently changed from
    /// `B` to `A` -- violating `Q-3`'s guarantee that a definition is
    /// neither added, removed, nor modified.
    #[test]
    fn nested_carrier_in_second_container_rewrite_rejected_case_n1() {
        let content = multi_container_content(
            &[
                &(paragraph_style_with_margin("A", "0cm")
                    + &paragraph_style_with_margin("B", "0cm")),
                &(nested_carrier_style("A", "9cm", "B") + &paragraph_style_with_margin("B", "9cm")),
            ],
            TWO_PARAGRAPH_AB_BODY,
        );
        assert_eq!(
            run_converge_paragraph_repair(&content),
            Err("REPAIR_POSTCONDITION_STYLE_MODIFIED".to_owned())
        );
    }

    /// `N4`: the nested carrier's reference points to a name (`C`) that is
    /// **defined only once** in the whole document.
    ///
    /// With no duplicate name anywhere in the document, clause 10 never
    /// fires regardless of how broadly it is scoped, so this case proves
    /// that this class of bug is orthogonal to duplicate definitions.
    #[test]
    fn nested_carrier_single_definition_in_second_container_rewrite_rejected_case_n4() {
        let content = multi_container_content(
            &[
                &(paragraph_style_with_margin("A", "0cm")
                    + &paragraph_style_with_margin("B", "0cm")),
                &nested_carrier_style("C", "9cm", "B"),
            ],
            TWO_PARAGRAPH_AB_BODY,
        );
        assert_eq!(
            run_converge_paragraph_repair(&content),
            Err("REPAIR_POSTCONDITION_STYLE_MODIFIED".to_owned())
        );
    }

    /// `N2`/`N5`: the nested carrier is in the **first** container ⇒
    /// rejected both before and after the fix (negative control).
    ///
    /// These two cases pin down that widening the ledger's scan did **not**
    /// touch the protection the first container already had. They also
    /// share the same internal error code as `N1`/`N4`, showing that what
    /// changed is the ledger's *field of view*, not the rejection
    /// predicate itself.
    #[test]
    fn nested_carrier_in_first_container_still_rejected_cases_n2_n5() {
        let n2 = multi_container_content(
            &[
                &(nested_carrier_style("A", "0cm", "B") + &nested_carrier_style("B", "0cm", "B")),
                &(paragraph_style_with_margin("A", "9cm")
                    + &paragraph_style_with_margin("B", "9cm")),
            ],
            TWO_PARAGRAPH_AB_BODY,
        );
        let n5 = multi_container_content(
            &[
                &(paragraph_style_with_margin("A", "0cm")
                    + &paragraph_style_with_margin("B", "0cm")
                    + &nested_carrier_style("C", "3cm", "B")),
                &paragraph_style_with_margin("D", "9cm"),
            ],
            TWO_PARAGRAPH_AB_BODY,
        );
        for (label, content) in [("N2", n2), ("N5", n5)] {
            assert_eq!(
                run_converge_paragraph_repair(&content),
                Err("REPAIR_POSTCONDITION_STYLE_MODIFIED".to_owned()),
                "the {label} case must be rejected both before and after the fix"
            );
        }
    }

    /// `N3`: the nested carrier's reference name (`Z`) is **not** in the
    /// rename map ⇒ still accepted (positive-acceptance control).
    ///
    /// This is what gives the test its discriminating power: if the
    /// widened scan were mistakenly written as "reject whenever a
    /// container has a nested carrier at all", this case would
    /// immediately turn red -- a rejection must come from "the rewrite
    /// actually touches a definition", not from nesting by itself.
    #[test]
    fn nested_carrier_not_in_rename_map_still_accepted_case_n3() {
        let content = multi_container_content(
            &[
                &(nested_carrier_style("A", "0cm", "Z") + &nested_carrier_style("B", "0cm", "Z")),
                &(paragraph_style_with_margin("A", "9cm")
                    + &paragraph_style_with_margin("B", "9cm")),
            ],
            TWO_PARAGRAPH_AB_BODY,
        );
        assert_eq!(run_converge_paragraph_repair(&content), Ok((1, 0)));
    }

    /// A cross-container unreferenced-definition construction: an
    /// unreferenced definition whose `(family, name)` key appears in more
    /// than one container. Before the fix, `P-3`'s cross-check falsely
    /// rejected this as a mismatch
    /// (`REPAIR_POSTCONDITION_DELETION_SET_MISMATCH`); after the fix, it
    /// is accepted.
    ///
    /// The two cases are same-key **identical content** and same-key
    /// **divergent content** -- the second rules out the possibility that
    /// acceptance only works because the two definitions happen to be
    /// equal. `Ok` means `P-3` passed and the metric improved.
    #[test]
    fn cross_container_same_key_unreferenced_definition_accepted() {
        let identical = multi_container_content(
            &[
                &(paragraph_style_with_margin("A", "0cm")
                    + &paragraph_style_with_margin("U", "3cm")),
                &paragraph_style_with_margin("U", "3cm"),
            ],
            SINGLE_PARAGRAPH_A_BODY,
        );
        let divergent = multi_container_content(
            &[
                &(paragraph_style_with_margin("A", "0cm")
                    + &paragraph_style_with_margin("U", "3cm")),
                &paragraph_style_with_margin("U", "7cm"),
            ],
            SINGLE_PARAGRAPH_A_BODY,
        );
        for (label, content) in [
            ("identical content", identical),
            ("divergent content", divergent),
        ] {
            let (before, after, _) = delete_full_outcome(&content).unwrap_or_else(|code| {
                panic!("{label}: must be accepted after the fix, got {code}")
            });
            assert!(before > after, "{label}: the metric must improve");
            assert_eq!((before, after), (1, 0), "{label}");
        }
    }

    /// Documents a known limitation: when an unreferenced definition
    /// exists **only** in the second container, the executor and selector
    /// cannot see it, so the metric does not improve.
    ///
    /// This case records a **limitation, not an endorsement**: the fix
    /// only widens the ledger's (protection-side) container scan; it does
    /// **not** change the executor's or selector's field of view, which
    /// both remain scoped to the first container. Any future change that
    /// widens that field of view must revisit this test and take
    /// ownership of the change.
    #[test]
    fn limitation_unreferenced_definition_only_in_second_container_not_deleted() {
        let content = multi_container_content(
            &[
                &paragraph_style_with_margin("A", "0cm"),
                &paragraph_style_with_margin("U", "3cm"),
            ],
            SINGLE_PARAGRAPH_A_BODY,
        );
        let (before, after, output) =
            delete_full_outcome(&content).expect("execution must not fail");
        assert_eq!(
            before, after,
            "the first-container-only field of view cannot see it, so the metric does not improve"
        );
        assert!(
            output.contains(r#"style:name="U""#),
            "the unreferenced definition in the second container remains in the output"
        );
    }

    /// Documents a known limitation: when each of two containers has a
    /// different unreferenced definition, only the one in the first
    /// container gets deleted.
    ///
    /// Same caveat as above -- this records a limitation, not an
    /// endorsement.
    #[test]
    fn limitation_only_deletes_unreferenced_definitions_in_first_container() {
        let content = multi_container_content(
            &[
                &(paragraph_style_with_margin("A", "0cm")
                    + &paragraph_style_with_margin("U", "3cm")),
                &paragraph_style_with_margin("V", "7cm"),
            ],
            SINGLE_PARAGRAPH_A_BODY,
        );
        let (before, after, output) =
            delete_full_outcome(&content).expect("execution must not fail");
        assert_eq!((before, after), (1, 0));
        assert!(
            !output.contains(r#"style:name="U""#),
            "U, in the first container, must be deleted"
        );
        assert!(
            output.contains(r#"style:name="V""#),
            "V, in the second container, is outside the executor's field of view and remains in the output"
        );
    }

    fn measure_parent_chain_precondition(content: &[u8]) -> std::result::Result<u64, String> {
        measure_repair_metric(
            &delete_op(),
            content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &control(),
        )
        .map_err(|error| error.diagnostic().code.clone())
    }

    /// `T1`: a false match across families sharing the same name is **no
    /// longer** incorrectly rejected.
    #[test]
    fn cross_family_same_name_no_longer_misclassified_as_parent_chain() {
        // Control: different names ⇒ this already passed before the fix
        assert_eq!(
            measure_parent_chain_precondition(&parent_chain_precondition_content(
                Some("text"),
                "TX"
            )),
            Ok(1),
            "control case"
        );
        // Target: same name but different family ⇒ passes after the fix, with the same metric as the control
        assert_eq!(
            measure_parent_chain_precondition(&parent_chain_precondition_content(
                Some("text"),
                "Standard"
            )),
            Ok(1),
            "a same name across different families must not be treated as a style lineage"
        );
    }

    /// `T2`: a genuine lineage within the **same family** is still
    /// rejected -- one case each for `paragraph` and `text`.
    #[test]
    fn genuine_same_family_parent_chain_still_rejected() {
        for (family, child_family) in [("paragraph", "paragraph"), ("text", "text")] {
            let styles = concat!(
                r#"<style:style style:name="BASE" style:family="{f}">"#,
                r#"<style:text-properties fo:font-weight="bold"/></style:style>"#,
                r#"<style:style style:name="DERIVED" style:family="{cf}" style:parent-style-name="BASE">"#,
                r#"<style:text-properties fo:font-style="italic"/></style:style>"#
            )
            .replace("{f}", family)
            .replace("{cf}", child_family);
            let content = odt_content(&styles, r#"<text:p text:style-name="P1">x</text:p>"#);
            assert_eq!(
                measure_parent_chain_precondition(&content),
                Err("REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED".to_owned()),
                "a genuine same-family lineage for {family} must remain rejected"
            );
        }
    }

    /// `T3a`-`T3d`: all four directions of a missing/empty `family` are
    /// conservatively rejected.
    ///
    /// An earlier, more literal implementation would **admit** the case
    /// where the child has a family but the candidate parent's family is
    /// missing -- this test pins down the symmetric rule that closes that
    /// gap.
    #[test]
    fn missing_or_empty_family_conservatively_rejected_in_all_four_directions() {
        // T3b/T3d: the child has a family (paragraph), the candidate is missing/has an empty family
        for candidate_family in [None, Some("")] {
            assert_eq!(
                measure_parent_chain_precondition(&parent_chain_precondition_content(
                    candidate_family,
                    "Standard"
                )),
                Err("REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED".to_owned()),
                "candidate family={candidate_family:?} must be conservatively rejected"
            );
        }
        // T3a/T3c: the child is missing/has an empty family, the candidate has a family
        for child_family in ["", " style:family=\"\""] {
            let attribute = if child_family.is_empty() {
                String::new()
            } else {
                child_family.to_owned()
            };
            let styles = concat!(
                r#"<style:style style:name="BASE" style:family="paragraph">"#,
                r#"<style:paragraph-properties fo:margin-top="1cm"/></style:style>"#,
                r#"<style:style style:name="DERIVED"{a} style:parent-style-name="BASE">"#,
                r#"<style:text-properties fo:font-weight="bold"/></style:style>"#
            )
            .replace("{a}", &attribute);
            let content = odt_content(&styles, r#"<text:p text:style-name="P1">x</text:p>"#);
            assert_eq!(
                measure_parent_chain_precondition(&content),
                Err("REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED".to_owned()),
                "child family={child_family:?} must be conservatively rejected"
            );
        }
    }

    /// `T5`: a genuine same-family lineage with an **empty name** is
    /// still rejected.
    ///
    /// `referenced_tokens()` uses `split_whitespace()`, so an empty name
    /// produces **zero tokens** -- the conservative reference scan does
    /// not cover this case on its own. This fix must not regress that
    /// existing coverage: within the same family, an empty name is still
    /// the same key under `(family, name)`.
    #[test]
    fn empty_name_same_family_genuine_chain_still_rejected() {
        let styles = concat!(
            r#"<style:style style:name="" style:family="paragraph">"#,
            r#"<style:paragraph-properties fo:margin-top="1cm"/></style:style>"#,
            r#"<style:style style:name="CHILD" style:family="paragraph" style:parent-style-name="">"#,
            r#"<style:paragraph-properties fo:margin-top="2cm"/></style:style>"#
        );
        let content = odt_content(styles, r#"<text:p text:style-name="P1">x</text:p>"#);
        assert_eq!(
            measure_parent_chain_precondition(&content),
            Err("REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED".to_owned()),
            "a genuine same-family lineage with an empty name must remain rejected (the conservative scan does not cover it)"
        );
    }

    /// `S4`: `converge`'s precondition handling is **completely
    /// unchanged** -- uses a **genuine** duplicate group plus a style
    /// lineage, rather than taking the trivial `in_group.is_empty()`
    /// path.
    #[test]
    fn converge_precondition_handling_unchanged() {
        let same = |name: &str, parent: &str| {
            let parent_attribute = if parent.is_empty() {
                String::new()
            } else {
                format!(r#" style:parent-style-name="{parent}""#)
            };
            format!(
                r#"<style:style style:name="{name}" style:family="paragraph"{parent_attribute}><style:paragraph-properties fo:margin-top="1cm"/></style:style>"#
            )
        };
        // Two members with the same fingerprint, each with a user ⇒ a genuine duplicate group exists
        let styles = format!("{}{}", same("A1", ""), same("A2", ""));
        let content = odt_content(
            &styles,
            r#"<text:p text:style-name="A1">a</text:p><text:p text:style-name="A2">b</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(
                &converge_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .map_err(|error| error.diagnostic().code.clone()),
            Ok(1),
            "converge must pass its precondition when a convergeable group exists"
        );
        // A group member carries an automatic-to-automatic style lineage ⇒ converge still rejects it under its own clause.
        // **Both members must share the same parent** -- if only one did, their fingerprints would
        // differ, no group would form, and the lineage check (which only runs on group members)
        // would never execute.
        let chained = format!(
            "{}{}{}",
            same("BASE", ""),
            same("A1", "BASE"),
            same("A2", "BASE")
        );
        let content = odt_content(
            &chained,
            r#"<text:p text:style-name="A1">a</text:p><text:p text:style-name="A2">b</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(
                &converge_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .map_err(|error| error.diagnostic().code.clone()),
            Err("REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED".to_owned()),
            "converge's style-lineage clause must not be changed by this fix"
        );
    }

    // ---- declared-part diff reconstruction ----

    /// Builds a content.xml that satisfies both operations' preconditions.
    fn declared_part_diff_content(styles: &str, body: &str) -> Vec<u8> {
        odt_content(styles, body)
    }

    fn forged_repair_execution(
        op: &RepairOperation,
        rewritten: Vec<u8>,
        before: u64,
    ) -> RepairExecution {
        RepairExecution {
            rewritten: vec![("content.xml".to_owned(), rewritten)],
            declared_parts: op.declared_parts(),
            metric: RepairMetric {
                name: op.metric_name().to_owned(),
                direction: op.metric_direction(),
                before,
                after: 0,
            },
            renamed: Vec::new(),
        }
    }

    /// Runs the real execution, applies **exactly one** substitution to
    /// the output, then feeds it to the postcondition check.
    fn tamper_and_check_postcondition(
        op: &RepairOperation,
        content: &[u8],
        from: &str,
        to: &str,
    ) -> std::result::Result<(), String> {
        let execution = execute_repair_operation(
            content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            op,
            &control(),
        )
        .expect("execute");
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        let tampered = out.replacen(from, to, 1);
        assert_ne!(
            tampered, out,
            "the tampering must actually take effect: {from}"
        );
        let forged = forged_repair_execution(op, tampered.into_bytes(), execution.metric.before);
        verify_repair_postconditions(
            op,
            content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &forged,
            &control(),
        )
        .map_err(|error| error.diagnostic().code.clone())
    }

    fn delete_positional_blind_spot_content() -> Vec<u8> {
        // `P1`'s definition deliberately contains a text node (`DEFTEXT`) --
        // `canonical_style()` only recurses into element children, so a
        // change to this text node used to go undetected.
        let p1 = r#"<style:style style:name="P1" style:family="paragraph">DEFTEXT<style:paragraph-properties fo:margin-top="0cm"/></style:style>"#;
        declared_part_diff_content(
            &format!("{}{}", p1, para_style("ORPHAN0")),
            concat!(
                r#"<text:p text:style-name="P1">alpha</text:p>"#,
                r#"<!--keep--><?keep data?>"#,
                r#"<text:bookmark text:name="mark"/>stray"#
            ),
        )
    }

    /// `T1`-`T5`: `delete`'s **positional** blind spots -- places the
    /// projection does not cover. Before this fix, tampering there always
    /// went undetected; after it, it always raises `UNEXPECTED_REWRITE`.
    #[test]
    fn delete_closes_all_positional_blind_spots() {
        let content = delete_positional_blind_spot_content();
        // Each case carries an **expected code**: cases that used to go
        // undetected before this fix expect `UNEXPECTED_REWRITE`; cases the
        // projection already covered keep their previous code (part of the
        // `S4` coverage).
        let cases: &[(&str, &str, &str, &str)] = &[
            (
                "T1 renaming a non-projected element",
                "text:bookmark",
                "text:bookmarkX",
                "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            ),
            (
                "T3 changing a non-style attribute value",
                r#"text:name="mark""#,
                r#"text:name="markX""#,
                "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            ),
            (
                "T4 bare text outside the projection",
                ">stray<",
                ">strayX<",
                "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            ),
            // This case is now caught by `P-3` rather than `P-4` -- the
            // ledger's canonical serialization now sees a `style:style`
            // element's text-node children, and `P-3` runs before `P-4`.
            // It is still caught either way; only which check catches it
            // has changed.
            (
                "T5 text inside a style definition",
                ">DEFTEXT<",
                ">DEFTEXX<",
                "REPAIR_POSTCONDITION_STYLE_MODIFIED",
            ),
            (
                "T6a changing a comment's content",
                "<!--keep-->",
                "<!--keepX-->",
                "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            ),
            (
                "T6b changing a processing instruction's content",
                "<?keep data?>",
                "<?keep dataX?>",
                "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            ),
            // Control: body text the projection does see is still caught by
            // the existing `P-2` check (code unchanged)
            (
                "C1 body text visible to the projection",
                ">alpha<",
                ">alphaX<",
                "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED",
            ),
        ];
        for (label, from, to, expected) in cases {
            let code = tamper_and_check_postcondition(&delete_op(), &content, from, to)
                .expect_err(&format!("{label} must be caught"));
            assert_eq!(&code, expected, "{label}: wrong code");
        }
    }

    /// `T7`: a **namespace declaration** -- a blind spot **shared** by
    /// both operations.
    #[test]
    fn unused_namespace_declaration_change_is_blocked() {
        let content = delete_positional_blind_spot_content();
        let code = tamper_and_check_postcondition(
            &delete_op(),
            &content,
            "<office:document-content ",
            r#"<office:document-content xmlns:zz="urn:zz" "#,
        )
        .expect_err("adding an unused xmlns declaration must be caught");
        assert_eq!(code, "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE");
    }

    /// `T9`: adding a child element that is **not** `style:style` inside
    /// `automatic-styles` -- the ledger only tracks `style:style`, so this
    /// used to go undetected.
    #[test]
    fn new_non_style_element_inside_automatic_styles_is_blocked() {
        let content = delete_positional_blind_spot_content();
        let code = tamper_and_check_postcondition(
            &delete_op(),
            &content,
            "</office:automatic-styles>",
            r#"<text:list-style style:name="L1"/></office:automatic-styles>"#,
        )
        .expect_err("adding a non-style:style child element must be caught");
        assert_eq!(code, "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE");
    }

    /// `T10`/`T11`: a **dimensional** blind spot in `converge` — it compares
    /// every node in the whole tree, but **only compares attribute tables**,
    /// so renaming an element or changing text content used to slip through
    /// unnoticed.
    #[test]
    fn converge_closes_all_dimensional_blind_spots() {
        let same = |name: &str| {
            format!(
                r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>"#
            )
        };
        let content = declared_part_diff_content(
            &format!("{}{}", same("A1"), same("A2")),
            r#"<text:p text:style-name="A1">alpha</text:p><text:p text:style-name="A2">beta</text:p>"#,
        );
        // T11: change a text node's content
        let code = tamper_and_check_postcondition(&converge_op(), &content, ">alpha<", ">alphaX<")
            .expect_err("changing text content must be caught");
        assert_eq!(code, "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE");
    }

    /// `T12`: **output equals input**, yet the metric claims an
    /// improvement.
    ///
    /// `Q-4`/`Q-5` only require that "**if** there is a difference, it must
    /// be a group member being rewritten to its canonical form" — an empty
    /// difference set trivially satisfies that, and `G-2`'s metric is never
    /// recomputed from `rewritten`. This combination used to slip through
    /// uncaught.
    #[test]
    fn converge_no_longer_allows_a_no_op_output() {
        let same = |name: &str| {
            format!(
                r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>"#
            )
        };
        let content = declared_part_diff_content(
            &format!("{}{}", same("A1"), same("A2")),
            r#"<text:p text:style-name="A1">alpha</text:p><text:p text:style-name="A2">beta</text:p>"#,
        );
        // Run a real execution to get a valid serialized form, then
        // replace it wholesale with an "unconverged" version
        let execution = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &converge_op(),
            &control(),
        )
        .expect("execute");
        assert!(
            execution.metric.before > 0,
            "this fixture must actually have a convergeable group"
        );
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        let noop = out.replacen(
            r#"text:style-name="A1">beta"#,
            r#"text:style-name="A2">beta"#,
            1,
        );
        assert_ne!(noop, out);
        let forged =
            forged_repair_execution(&converge_op(), noop.into_bytes(), execution.metric.before);
        let error = verify_repair_postconditions(
            &converge_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &forged,
            &control(),
        )
        .expect_err("output equal to input while the metric claims an improvement must be caught");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"
        );
    }

    /// **Control**: an untampered real output must pass (the minimal form
    /// of this check).
    #[test]
    fn real_output_not_rejected_by_new_check() {
        for (op, content) in [
            (delete_op(), delete_positional_blind_spot_content()),
            (delete_text_op(), delete_positional_blind_spot_content()),
        ] {
            let execution = execute_repair_operation(
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &op,
                &control(),
            )
            .expect("execute");
            verify_repair_postconditions(
                &op,
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &execution,
                &control(),
            )
            .expect("a real output must not be rejected by the new check");
        }
    }

    /// `S7`: a **cross-instance shift in intern order** must not affect the
    /// verdict.
    ///
    /// A processing instruction's `target()` is a `NameId`, which is only
    /// meaningful within the `Xot` instance that produced it. `delete`
    /// removes an earlier subtree that may contain unique names, so the two
    /// sides' intern order can **genuinely** differ.
    #[test]
    fn cross_instance_intern_order_shift_does_not_affect_verdict() {
        let mut left = Xot::new();
        // The left side interns a batch of names that only appear in the
        // subtree that will be deleted.
        let left_root = left
            .parse(r#"<r xmlns:t="urn:t"><t:z1/><t:z2/><t:z3/><?keep d?>x</r>"#)
            .unwrap();
        let mut right = Xot::new();
        let right_root = right
            .parse(r#"<r xmlns:t="urn:t"><?keep d?>x</r>"#)
            .unwrap();
        // Both trees' PI target strings are identical; their raw ids are
        // not.
        let target = |xot: &Xot, root| -> xot::NameId {
            xot.descendants(root)
                .find_map(|node| match xot.value(node) {
                    Value::ProcessingInstruction(pi) => Some(pi.target()),
                    _ => None,
                })
                .expect("pi")
        };
        let left_target = target(&left, left_root);
        let right_target = target(&right, right_root);
        assert_eq!(
            left.name_ns_str(left_target),
            right.name_ns_str(right_target),
            "the strings must be identical"
        );
        // Delete the three "z" elements on the left, so the two trees end
        // up with **identical content but different intern order**.
        let doomed: Vec<Node> = left
            .descendants(left_root)
            .filter(|node| {
                left.element(*node)
                    .is_some_and(|e| left.name_ns_str(e.name()).0.starts_with('z'))
            })
            .collect();
        for node in doomed {
            left.remove(node).unwrap();
        }
        assert!(
            trees_equal(&left, left_root, &right, right_root, &control()).unwrap(),
            "different intern order but identical content ⇒ must compare equal"
        );
        // Negative case: different PI data ⇒ must compare unequal.
        let mut other = Xot::new();
        let other_root = other
            .parse(r#"<r xmlns:t="urn:t"><?keep dX?>x</r>"#)
            .unwrap();
        assert!(
            !trees_equal(&left, left_root, &other, other_root, &control()).unwrap(),
            "different PI data ⇒ must compare unequal"
        );
    }

    /// `S1c`: a **pathological population** — shapes that were not covered
    /// by any test before this check existed, and that are exactly where a
    /// new gate is most likely to false-positive.
    ///
    /// Covers: pretty-printed whitespace plus adjacent text consolidation,
    /// contiguous and non-contiguous multi-node deletions, comments/PIs
    /// interleaved between deleted nodes, deeply nested namespace scopes,
    /// duplicate definitions with the same `(family, name)`, two families at
    /// once, and `converge` with multiple groups and partial users.
    #[test]
    fn real_output_not_rejected_on_pathological_population() {
        let orphan = |name: &str| {
            format!(
                r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="0cm"/></style:style>"#
            )
        };
        let text_orphan = |name: &str| {
            format!(
                r#"<style:style style:name="{name}" style:family="text"><style:text-properties fo:font-weight="bold"/></style:style>"#
            )
        };
        let cases: Vec<(&str, String, String)> = vec![
            (
                "pretty-printed whitespace plus adjacent text consolidation",
                format!("\n  {}\n  {}\n  {}\n  ", para_style("KEEP"), orphan("A"), orphan("B")),
                r#"<text:p text:style-name="KEEP">x</text:p>"#.to_owned(),
            ),
            (
                "contiguous multi-node deletion",
                format!("{}{}{}{}", para_style("KEEP"), orphan("A"), orphan("B"), orphan("C")),
                r#"<text:p text:style-name="KEEP">x</text:p>"#.to_owned(),
            ),
            (
                "non-contiguous deletion (separated by a retained style)",
                format!(
                    "{}{}{}{}{}",
                    orphan("A"), para_style("KEEP"), orphan("B"), para_style("KEEP2"), orphan("C")
                ),
                r#"<text:p text:style-name="KEEP">x</text:p><text:p text:style-name="KEEP2">y</text:p>"#.to_owned(),
            ),
            (
                "comment/PI interleaved between deleted nodes",
                format!(
                    "{}<!--c1-->{}<?pi d?>{}",
                    para_style("KEEP"), orphan("A"), orphan("B")
                ),
                r#"<text:p text:style-name="KEEP">x</text:p><!--body--><?bodypi d?>"#.to_owned(),
            ),
            (
                "duplicate orphans with the same (family,name)",
                format!("{}{}{}", para_style("KEEP"), orphan("DUP"), orphan("DUP")),
                r#"<text:p text:style-name="KEEP">x</text:p>"#.to_owned(),
            ),
            (
                "two families coexisting",
                format!(
                    "{}{}{}{}",
                    para_style("KEEP"), orphan("A"), text_orphan("T1"), text_orphan("T2")
                ),
                r#"<text:p text:style-name="KEEP">x</text:p>"#.to_owned(),
            ),
        ];
        for (label, styles, body) in cases {
            let content = odt_content(&styles, &body);
            for op in [
                delete_op(),
                delete_text_op(),
                converge_op(),
                converge_text_op(),
            ] {
                let Ok(execution) = execute_repair_operation(
                    &content,
                    &minimal_styles(),
                    &crate::package_update::ExtraParts::default(),
                    &op,
                    &control(),
                ) else {
                    continue; // rejected by a precondition — out of scope for this check
                };
                verify_repair_postconditions(
                    &op,
                    &content,
                    &minimal_styles(),
                    &crate::package_update::ExtraParts::default(),
                    &execution,
                    &control(),
                )
                .unwrap_or_else(|error| {
                    panic!(
                        "real output for {label} was rejected: {}",
                        error.diagnostic().code
                    )
                });
            }
        }
    }

    /// `S1c` (the `converge` branch): **multiple groups plus partial
    /// users**.
    #[test]
    fn converge_real_output_with_multiple_groups_and_partial_users_not_rejected() {
        let styled = |name: &str, margin: &str| {
            format!(
                r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="{margin}"/></style:style>"#
            )
        };
        // Two fingerprint groups: {G1a,G1b} and {G2a,G2b}; plus a LONE style
        // with no users.
        let styles = format!(
            "{}{}{}{}{}",
            styled("G1a", "1cm"),
            styled("G1b", "1cm"),
            styled("G2a", "2cm"),
            styled("G2b", "2cm"),
            styled("LONE", "3cm")
        );
        let body = concat!(
            r#"<text:p text:style-name="G1a">a</text:p>"#,
            r#"<text:p text:style-name="G1b">b</text:p>"#,
            r#"<text:p text:style-name="G2a">c</text:p>"#,
            r#"<text:p text:style-name="G2b">d</text:p>"#,
            r#"<text:p text:style-name="G2b">e</text:p>"#
        );
        let content = odt_content(&styles, body);
        let execution = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &converge_op(),
            &control(),
        )
        .expect("execute");
        assert!(
            execution.metric.before >= 2,
            "this fixture must have multiple convergeable groups"
        );
        verify_repair_postconditions(
            &converge_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .expect("real output from converging multiple groups must not be rejected");
    }

    /// `S1d`: a **differential property test** — for a batch of
    /// deterministically generated accepted trees, `execute`'s real output
    /// **must** pass the new check.
    ///
    /// This turns the finite examples in `S1`/`S1b`/`S1c` into a general
    /// property: "as long as the executor only does what it declares, the
    /// rebuild is guaranteed to match".
    #[test]
    fn property_differential_real_output_always_passes() {
        // Deterministic pseudo-random (no `rand` dependency).
        let mut seed: u64 = 0x0062_0021;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut checked = 0u32;
        for case in 0..64u32 {
            let orphans = (next() % 5) as usize;
            let keeps = 1 + (next() % 3) as usize;
            let dups = (next() % 3) as usize;
            let mut styles = String::new();
            for index in 0..keeps {
                styles.push_str(&format!(
                    r#"<style:style style:name="K{index}" style:family="paragraph"><style:paragraph-properties fo:margin-top="{}cm"/></style:style>"#,
                    index % 2
                ));
            }
            for index in 0..orphans {
                styles.push_str(&format!(
                    r#"<style:style style:name="O{index}" style:family="paragraph"><style:paragraph-properties fo:margin-top="9cm"/></style:style>"#
                ));
                if next() % 3 == 0 {
                    styles.push_str("<!--between-->");
                }
            }
            for index in 0..dups {
                styles.push_str(&format!(
                    r#"<style:style style:name="D" style:family="paragraph"><style:paragraph-properties fo:margin-top="{index}cm"/></style:style>"#
                ));
            }
            let mut body = String::new();
            for index in 0..keeps {
                body.push_str(&format!(
                    r#"<text:p text:style-name="K{index}">t{index}</text:p>"#
                ));
                if next() % 4 == 0 {
                    body.push_str("<!--c--><?pi d?>");
                }
            }
            let content = odt_content(&styles, &body);
            for op in [delete_op(), converge_op()] {
                let Ok(execution) = execute_repair_operation(
                    &content,
                    &minimal_styles(),
                    &crate::package_update::ExtraParts::default(),
                    &op,
                    &control(),
                ) else {
                    continue;
                };
                verify_repair_postconditions(&op, &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
                .unwrap_or_else(|error| {
                    panic!(
                        "real output for case {case} (orphans={orphans} keeps={keeps} dups={dups}) was rejected: {}",
                        error.diagnostic().code
                    )
                });
                checked += 1;
            }
        }
        assert!(checked >= 64, "too few cases actually exercised: {checked}");
    }

    // ---- The ledger is a family-aware multiset that preserves multiplicity ----

    /// A definition missing `style:family` (reachable among accepted
    /// inputs, though not schema-compliant).
    fn family_less_style(name: &str, weight: &str) -> String {
        format!(
            r#"<style:style style:name="{name}"><style:text-properties fo:font-weight="{weight}"/></style:style>"#
        )
    }

    fn forged_delete_execution(rewritten: Vec<u8>, before: u64, after: u64) -> RepairExecution {
        RepairExecution {
            rewritten: vec![("content.xml".to_owned(), rewritten)],
            declared_parts: delete_op().declared_parts(),
            metric: RepairMetric {
                name: delete_op().metric_name().to_owned(),
                direction: delete_op().metric_direction(),
                before,
                after,
            },
            renamed: Vec::new(),
        }
    }

    /// `T1`/`T1b`: a legal same-name-across-families case no longer
    /// false-positives a postcondition.
    #[test]
    fn cross_family_same_name_no_longer_false_positive() {
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                para_style("T1"),
                text_style("T1")
            ),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        for (op, expected_before) in [(delete_op(), 1_u64), (delete_text_op(), 1_u64)] {
            let execution = execute_repair_operation(
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &op,
                &control(),
            )
            .unwrap();
            assert_eq!(execution.metric.before, expected_before);
            assert_eq!(execution.metric.after, 0);
            verify_repair_postconditions(&op, &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
                .expect("a same name across families is a legitimate input; the postcondition must not misreport it");
        }
    }

    /// The verdict does **not** depend on the order in which the two definitions are written.
    #[test]
    fn postcondition_does_not_depend_on_definition_order() {
        let front = format!(
            "{}{}{}",
            text_style("T1"),
            para_style("P1"),
            para_style("T1")
        );
        let last = format!(
            "{}{}{}",
            para_style("P1"),
            para_style("T1"),
            text_style("T1")
        );
        for styles in [front, last] {
            let content = odt_content(&styles, r#"<text:p text:style-name="P1">x</text:p>"#);
            for op in [delete_op(), delete_text_op()] {
                let execution = execute_repair_operation(
                    &content,
                    &minimal_styles(),
                    &crate::package_update::ExtraParts::default(),
                    &op,
                    &control(),
                )
                .unwrap();
                verify_repair_postconditions(
                    &op,
                    &content,
                    &minimal_styles(),
                    &crate::package_update::ExtraParts::default(),
                    &execution,
                    &control(),
                )
                .expect("all four (position x family) combinations must give the same result");
            }
        }
    }

    /// `T2b`: a **forged** output that keeps the target family's candidate
    /// but deletes the same-named style from a different family instead.
    ///
    /// This is the case that actually distinguishes a half-finished
    /// implementation: if `expected` still keyed only on the name, all four
    /// of `T2`'s normal-execution cases would still pass, and only this one
    /// would fail.
    #[test]
    fn forged_wrong_family_deletion_is_blocked() {
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                para_style("T1"),
                text_style("T1")
            ),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        // The real target is paragraph/T1, but the forged output keeps it
        // and deletes text/T1 instead.
        let forged = odt_content(
            &format!("{}{}", para_style("P1"), para_style("T1")),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        let error = verify_repair_postconditions(
            &delete_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &forged_delete_execution(forged, 1, 0),
            &control(),
        )
        .expect_err("deleting from the wrong family must be caught");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_DELETION_SET_MISMATCH"
        );
    }

    /// `T4`: a third variant of the same root cause — same name, but
    /// **missing `style:family`**.
    #[test]
    fn missing_family_same_name_definition_no_longer_false_positive() {
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                para_style("ORPHAN0"),
                family_less_style("ORPHAN0", "bold")
            ),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        let execution = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &delete_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(execution.metric.before, 1);
        assert_eq!(execution.metric.after, 0);
        verify_repair_postconditions(
            &delete_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .expect("a same-named definition missing family must not false-positive the postcondition");
    }

    /// `T5`: a **forged** output that sneaks in one extra deletion of a
    /// same-named definition that is missing `family`.
    ///
    /// This is the counterexample to an earlier, rejected design where a
    /// missing family was filled in with an empty string: under that
    /// design two same-named, family-less definitions would still share
    /// one key and overwrite each other, so deleting one extra of them
    /// would leave no trace. Only **preserving multiplicity** in the ledger
    /// catches this.
    #[test]
    fn forged_extra_deletion_of_family_less_definition_is_blocked() {
        let content = odt_content(
            &format!(
                "{}{}{}{}",
                para_style("P1"),
                para_style("ORPHAN0"),
                family_less_style("NF", "bold"),
                family_less_style("NF", "normal")
            ),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        // The correct output only deletes paragraph/ORPHAN0; the forged
        // output additionally deletes the first family-less NF.
        let forged = odt_content(
            &format!("{}{}", para_style("P1"), family_less_style("NF", "normal")),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        let error = verify_repair_postconditions(
            &delete_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &forged_delete_execution(forged, 1, 0),
            &control(),
        )
        .expect_err("an extra deletion of a family-less definition must be caught");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_DELETION_SET_MISMATCH"
        );
    }

    /// `T6`: when duplicate unreferenced definitions with the same
    /// `(family, name)` are **all correctly deleted**, this must pass.
    ///
    /// Pins down the counting semantics: `stats.autoContentStyles` counts
    /// **distinct keys**, and comparing it against the multiset's raw entry
    /// count would turn this case into a false positive.
    #[test]
    fn duplicate_unreferenced_definitions_same_key_all_deleted_correctly_passes() {
        let dup = |margin: &str| {
            format!(
                r#"<style:style style:name="DUP" style:family="paragraph"><style:paragraph-properties fo:margin-top="{margin}"/></style:style>"#
            )
        };
        let content = odt_content(
            &format!("{}{}{}", para_style("KEEP"), dup("2cm"), dup("3cm")),
            r#"<text:p text:style-name="KEEP">x</text:p>"#,
        );
        let execution = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &delete_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(execution.metric.before, 2);
        assert_eq!(execution.metric.after, 0);
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(
            !out.contains(r#"style:name="DUP""#),
            "both same-keyed definitions should be deleted"
        );
        verify_repair_postconditions(&delete_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .expect("output is correct; the cross-check must not false-positive on the multiset's multiplicity");
    }

    /// `T7`: `Q-3`'s ability to catch a **forged definition deletion** (a
    /// negative control).
    #[test]
    fn forged_definition_deletion_is_blocked_by_q3() {
        let same = |name: &str| {
            format!(
                r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>"#
            )
        };
        let content = odt_content(
            &format!("{}{}", same("A1"), same("A2")),
            r#"<text:p text:style-name="A1">x</text:p><text:p text:style-name="A2">y</text:p>"#,
        );
        // Convergence only changes references, never definitions; the
        // forged output additionally deletes a definition.
        let forged = odt_content(
            &same("A1"),
            r#"<text:p text:style-name="A1">x</text:p><text:p text:style-name="A1">y</text:p>"#,
        );
        let execution = RepairExecution {
            rewritten: vec![("content.xml".to_owned(), forged)],
            declared_parts: converge_op().declared_parts(),
            metric: RepairMetric {
                name: converge_op().metric_name().to_owned(),
                direction: converge_op().metric_direction(),
                before: 1,
                after: 0,
            },
            renamed: Vec::new(),
        };
        let error = verify_repair_postconditions(
            &converge_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .expect_err("convergence must not delete a definition");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_STYLE_MODIFIED"
        );
    }

    /// `S1`: `converge`'s **precondition** handling of
    /// same-name-across-families is unchanged (this check does not touch
    /// it).
    #[test]
    fn converge_cross_family_precondition_unchanged() {
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                para_style("T1"),
                text_style("T1")
            ),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        for op in [converge_op(), converge_text_op()] {
            let error = measure_repair_metric(
                &op,
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control(),
            )
            .expect_err("clause 8 must still catch this");
            assert_eq!(
                error.diagnostic().code,
                "REPAIR_STYLE_NAME_FAMILY_COLLISION"
            );
        }
    }

    // ---- Convergence ----

    // ==================================================================
    // Clause 9 gate: behavioral test keys.
    // ==================================================================

    /// The `content.xml` fixture used by these tests: extra namespace
    /// declarations can be supplied.
    fn clause9_content(extra_ns: &str, styles: &str, body: &str) -> Vec<u8> {
        const LOEXT: &str = "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0";
        const TABLE: &str = "urn:oasis:names:tc:opendocument:xmlns:table:1.0";
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:loext="{LOEXT}" xmlns:table="{TABLE}" {extra_ns}><office:automatic-styles>{styles}</office:automatic-styles><office:body><office:text>{body}</office:text></office:body></office:document-content>"#
        )
        .into_bytes()
    }

    fn clause9_paragraph_style(name: &str, margin: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="{margin}"/></style:style>"#
        )
    }

    fn clause9_text_style(name: &str, margin: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="text"><style:text-properties fo:margin-top="{margin}"/></style:style>"#
        )
    }

    /// A clean group (paragraph): C/D share a fingerprint and both have
    /// carrier users ⇒ metric before = 1.
    const CLEAN_GROUP_BODY: &str =
        r#"<text:p text:style-name="C">c</text:p><text:p text:style-name="D">d</text:p>"#;

    fn clean_group_styles() -> String {
        format!(
            "{}{}",
            clause9_paragraph_style("C", "0cm"),
            clause9_paragraph_style("D", "0cm")
        )
    }

    /// Measures `converge`'s source-side result, returning `Ok(metric)` or
    /// `Err(public code)`.
    fn measure_converge_source_metric(
        op: &RepairOperation,
        content: &[u8],
    ) -> std::result::Result<u64, String> {
        measure_repair_metric(
            op,
            content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &control(),
        )
        .map_err(|error| error.diagnostic().code.clone())
    }

    /// The **load-bearing precondition of the closure argument**, pinned as
    /// a structural property.
    ///
    /// That argument depends, word for word, on "the gate's first
    /// condition and `duplicate_groups()`'s exclusion condition
    /// (`with_users.len() < 2`) are **the same predicate**". This used to
    /// be enforced by a textual grep over the source pinning that wording,
    /// but a later refactor turned `duplicate_groups()` into a one-line
    /// delegation, silently breaking that grep-based check — and a
    /// text-matching check that a routine refactor can break like that
    /// cannot carry the weight of a theorem. This test replaces it:
    ///
    /// [`converge_candidates`] **partitions** the buckets — every bucket
    /// either becomes a group or falls into `non_group_buckets`, with no
    /// overlap and nothing left out. The gate only reads the latter, so
    /// "the gate can only ever fire on a non-group bucket" is not two
    /// pieces of code that happen to agree, it is a fact guaranteed by the
    /// types.
    #[test]
    fn candidate_buckets_partitioned_into_group_and_non_group_without_overlap_or_gap() {
        // One group (C/D, both with users), one non-group bucket (A/B, no
        // users), and one single-member bucket (E, which belongs to
        // neither).
        let content = clause9_content(
            "",
            &format!(
                "{}{}{}{}",
                clause9_paragraph_style("A", "1cm"),
                clause9_paragraph_style("B", "1cm"),
                clean_group_styles(),
                clause9_paragraph_style("E", "2cm")
            ),
            &format!(r#"{CLEAN_GROUP_BODY}<text:p text:style-name="E">e</text:p>"#),
        );
        let (xot, document) = parse(&content, &control()).unwrap();
        let family = StyleFamily::Paragraph;
        let buckets = fingerprint_buckets(&xot, document, family);
        let candidates = converge_candidates(&xot, document, family);

        assert_eq!(
            buckets.len(),
            2,
            "two buckets, A/B and C/D; E is a single-member bucket and doesn't count"
        );
        assert_eq!(candidates.groups.len(), 1);
        assert_eq!(candidates.non_group_buckets.len(), 1);
        assert_eq!(
            candidates.groups.len() + candidates.non_group_buckets.len(),
            buckets.len(),
            "the partition must have no overlap and nothing left out"
        );

        let grouped: BTreeSet<&String> = candidates
            .groups
            .iter()
            .flat_map(|g| g.members.iter())
            .collect();
        let ungrouped: BTreeSet<&String> = candidates.non_group_buckets.iter().flatten().collect();
        assert!(
            grouped.is_disjoint(&ungrouped),
            "the same name must not appear in both a group and a non-group bucket"
        );

        // The routing criterion **is** condition one: `with_users < 2` ⇔ it
        // lands in non_group_buckets.
        let users = visible_users(&xot, document, family);
        for members in &candidates.non_group_buckets {
            let with_users = members
                .iter()
                .filter(|name| users.get(*name).copied().unwrap_or(0) > 0)
                .count();
            assert!(
                with_users < 2,
                "a non-group bucket must satisfy the gate's first condition"
            );
        }
        for group in &candidates.groups {
            let with_users = group
                .members
                .iter()
                .filter(|name| users.get(*name).copied().unwrap_or(0) > 0)
                .count();
            assert!(
                with_users >= 2,
                "a group must not satisfy the gate's first condition"
            );
        }
    }

    /// `K0-VISIBLE` (positive control) plus `K1-HIDDEN-ONLY` (the actual
    /// gap).
    ///
    /// Without clause 9, `K1` returns `REPAIR_METRIC_NOT_IMPROVED` —
    /// wrongly implying nothing is wrong. Clause 9 replaces that with
    /// `REPAIR_REFERENCE_OUTSIDE_PROJECTION`.
    /// **Without `K0`, `K1`'s rejection could just mean this whole code
    /// path always rejects.**
    #[test]
    fn clause9_turns_hidden_only_bucket_silence_into_explicit_rejection() {
        let visible = clause9_content(
            "",
            &format!(
                "{}{}",
                clause9_paragraph_style("A", "0cm"),
                clause9_paragraph_style("B", "0cm")
            ),
            r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#,
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &visible),
            Ok(1),
            "K0: positive control"
        );

        let hidden = clause9_content(
            "",
            &format!(
                "{}{}",
                clause9_paragraph_style("A", "0cm"),
                clause9_paragraph_style("B", "0cm")
            ),
            r#"<text:p loext:marker-style-name="A">a</text:p><text:p loext:marker-style-name="B">b</text:p>"#,
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &hidden),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned()),
            "K1: the silent false pass must be eliminated"
        );
    }

    /// `K3-MIXED`: **carries the full weight of the version bump** — a case
    /// that was `success` before and is rejected entirely now.
    ///
    /// A clean group P1/P2 plus a hidden-only bucket A/B. Clause 9 must run
    /// **before** the `in_group.is_empty()` early return, or this key would
    /// never fail even with a broken gate.
    #[test]
    fn whole_document_rejected_when_clean_group_and_poisoned_bucket_coexist() {
        let mixed = clause9_content(
            "",
            &format!(
                "{}{}{}{}",
                clause9_paragraph_style("P1", "0cm"),
                clause9_paragraph_style("P2", "0cm"),
                clause9_paragraph_style("A", "1cm"),
                clause9_paragraph_style("B", "1cm")
            ),
            concat!(
                r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P2">b</text:p>"#,
                r#"<text:p loext:marker-style-name="A">c</text:p>"#,
                r#"<text:p loext:marker-style-name="B">d</text:p>"#
            ),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &mixed),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned())
        );
    }

    /// Precision keys. **Both are needed**:
    ///
    /// * `K10-NOTAREF-ONLY`: `table:table@table:name` is `NotAReference`,
    ///   outside the gate's domain ⇒ must not trigger it;
    /// * `K13`: `table:table-cell@table:style-name` **is a `NodeRef`**, not
    ///   `NotAReference` — its family is `table-cell` ⇒ it gets filtered
    ///   out by the family check instead. `K10` alone would give a **false
    ///   sense of assurance** here, so it can't stand alone.
    #[test]
    fn gate_does_not_trigger_on_unaddressable_positions() {
        let not_a_reference = clause9_content(
            "",
            &format!(
                "{}{}",
                clause9_paragraph_style("A", "0cm"),
                clause9_paragraph_style("B", "0cm")
            ),
            concat!(
                r#"<text:p>x</text:p>"#,
                r#"<table:table table:name="A"><table:table-row><table:table-cell><text:p>c</text:p></table:table-cell></table:table-row></table:table>"#,
                r#"<table:table table:name="B"><table:table-row><table:table-cell><text:p>d</text:p></table:table-cell></table:table-row></table:table>"#
            ),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &not_a_reference),
            Ok(0),
            "K10: NotAReference must not trigger the gate (metric 0 ⇒ the engine reports NOT_IMPROVED)"
        );

        let cross_family = clause9_content(
            "",
            &format!(
                "{}{}{}",
                clause9_paragraph_style("A", "1cm"),
                clause9_paragraph_style("B", "1cm"),
                clean_group_styles()
            ),
            &format!(
                "{CLEAN_GROUP_BODY}{}",
                concat!(
                    r#"<table:table table:name="Tbl"><table:table-row>"#,
                    r#"<table:table-cell table:style-name="A"><text:p>x</text:p></table:table-cell>"#,
                    r#"<table:table-cell table:style-name="B"><text:p>y</text:p></table:table-cell>"#,
                    r#"</table:table-row></table:table>"#
                )
            ),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &cross_family),
            Ok(1),
            "K13: a NodeRef position in the table-cell family cannot refer to paragraph ⇒ must be filtered out by the family check"
        );
    }

    /// The two keys for the value-shape axis.
    ///
    /// * `K11-TOKEN-PHANTOM`: `text:style-name="A B"` is, under the pinned
    ///   schema, **one** (non-compliant) name ⇒ the gate compares the whole
    ///   value ⇒ it does not match A or B ⇒ still accepted. A mutation that
    ///   compares "whole value or token" would make this key fail — that
    ///   was a rule that got disproved.
    /// * `K12-CLASS-NAMES`: `text:class-names` is the only `styleNameRefs`
    ///   type attribute in the table ⇒ it gets split into tokens ⇒ it
    ///   matches. A mutation that always compares the whole value would
    ///   make this key fail.
    #[test]
    fn value_shape_checked_per_attribute_by_schema_type() {
        let phantom = clause9_content(
            "",
            &format!(
                "{}{}{}",
                clause9_paragraph_style("A", "1cm"),
                clause9_paragraph_style("B", "1cm"),
                clean_group_styles()
            ),
            &format!(r#"<text:p text:style-name="A B">phantom</text:p>{CLEAN_GROUP_BODY}"#),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &phantom),
            Ok(1),
            "K11: a single-value position must not be split into tokens"
        );

        let class_names = clause9_content(
            "",
            &format!(
                "{}{}",
                clause9_paragraph_style("P42", "0cm"),
                clause9_paragraph_style("P43", "0cm")
            ),
            r#"<text:p text:class-names="P42 P43">x</text:p>"#,
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &class_names),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned()),
            "K12: a styleNameRefs-type attribute must be split into tokens"
        );
    }

    /// `R1-SPACE-NAME-HIDDEN`: the **sole witness for "evaluate only on the
    /// source side"**.
    ///
    /// The group {"A B", "C D"} (both members with carrier users) ⇒ the
    /// gate's first condition does not hold on the source side. But
    /// **after convergence** "C D"'s carrier users drop to zero, while
    /// `loext:marker-style-name="C D"` (a whole-value match) plus "A B" (a
    /// carrier match) sums to 2 ⇒ if the gate were evaluated against the
    /// engine's own output, this key would flip to a rejection.
    ///
    /// Clause 7 does not catch this: it splits on whitespace and compares
    /// tokens, getting {"C", "D"}, neither of which equals a group member
    /// name that contains a space.
    #[test]
    fn clause9_does_not_evaluate_the_engines_own_output() {
        let content = clause9_content(
            "",
            &format!(
                "{}{}",
                clause9_paragraph_style("A B", "0cm"),
                clause9_paragraph_style("C D", "0cm")
            ),
            concat!(
                r#"<text:p text:style-name="A B">a</text:p>"#,
                r#"<text:p text:style-name="C D">b</text:p>"#,
                r#"<text:p loext:marker-style-name="C D">c</text:p>"#
            ),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &content),
            Ok(1),
            "the source side must be accepted"
        );

        let execution =
            execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &converge_op(), &control())
                .expect("execution must succeed -- the `after` measurement must not run clause 9 against the output");
        assert_eq!((execution.metric.before, execution.metric.after), (1, 0));

        // Pin the reverse case too: evaluating the gate against the
        // **output** really does trigger it ⇒ the step above is not
        // vacuously true.
        let rewritten = &execution.rewritten[0].1;
        let (xot, document) = parse(rewritten, &control()).unwrap();
        let candidates = converge_candidates(&xot, document, StyleFamily::Paragraph);
        let source_side = check_converge_preconditions(
            &xot,
            document,
            StyleFamily::Paragraph,
            &candidates,
            MetricSide::Source,
        );
        assert_eq!(
            source_side.unwrap_err().diagnostic().code,
            "REPAIR_REFERENCE_OUTSIDE_PROJECTION",
            "feeding the output back in as if it were the source really is caught by the gate -- so the MetricSide distinction is load-bearing"
        );
        assert!(
            check_converge_preconditions(
                &xot,
                document,
                StyleFamily::Paragraph,
                &candidates,
                MetricSide::Rewritten,
            )
            .is_ok(),
            "clause 9 must not run on the output side"
        );
    }

    /// The load-bearing key and negative control for the `text` family.
    ///
    /// In a real-world corpus, `loext:marker-style-name` **points to the
    /// `text` family in every single case observed**, so the `K1` shape
    /// only occurs in real documents for this family. Without a negative
    /// control, there is no way to tell "the gate correctly triggered" from
    /// "this whole code path rejects everything for the text family".
    #[test]
    fn text_family_gate_also_enforced_with_negative_control() {
        let poisoned = clause9_content(
            "",
            &format!(
                "{}{}{}{}",
                clause9_text_style("T1", "1cm"),
                clause9_text_style("T2", "1cm"),
                clause9_text_style("T8", "0cm"),
                clause9_text_style("T9", "0cm")
            ),
            concat!(
                r#"<text:p><text:span text:style-name="T8">c</text:span><text:span text:style-name="T9">d</text:span></text:p>"#,
                r#"<text:p loext:marker-style-name="T1">a</text:p>"#,
                r#"<text:p loext:marker-style-name="T2">b</text:p>"#
            ),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_text_op(), &poisoned),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned())
        );

        let control_only_clean = clause9_content(
            "",
            &format!(
                "{}{}",
                clause9_text_style("T8", "0cm"),
                clause9_text_style("T9", "0cm")
            ),
            r#"<text:p><text:span text:style-name="T8">c</text:span><text:span text:style-name="T9">d</text:span></text:p>"#,
        );
        assert_eq!(
            measure_converge_source_metric(&converge_text_op(), &control_only_clean),
            Ok(1),
            "negative control: a clean group in the text family must still be converged"
        );

        // The family-dual case: for a `text`-family target,
        // `text:p@text:style-name` (a NodeRef in the `paragraph` family)
        // cannot refer to it ⇒ filtered out by the family check ⇒ still
        // accepted. This mirrors `R2-SPAN-CROSSFAMILY`; together the two
        // pin down that the filter works correctly in **both** directions.
        let cross = clause9_content(
            "",
            &format!(
                "{}{}{}{}",
                clause9_text_style("A", "1cm"),
                clause9_text_style("B", "1cm"),
                clause9_text_style("C", "0cm"),
                clause9_text_style("D", "0cm")
            ),
            concat!(
                r#"<text:p><text:span text:style-name="A">a</text:span></text:p>"#,
                r#"<text:p text:style-name="B">b</text:p>"#,
                r#"<text:p><text:span text:style-name="C">c</text:span><text:span text:style-name="D">d</text:span></text:p>"#
            ),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_text_op(), &cross),
            Ok(1)
        );
    }

    /// **The gate's domain is every non-group bucket, not group members**
    /// — two pairs of contrasting cases that once revealed a real gap are
    /// checked in here so the gap cannot silently come back.
    ///
    /// `R14`: `table:covered-table-cell@table:style-name` refers to the same
    /// family as an ordinary cell and is now a determinate `NodeRef`, so the
    /// paragraph-family gate filters it out rather than failing closed.
    /// `R19`: `text:span@text:class-names` is **the same element, referring
    /// to the same family** as `R2`, but it goes through `KnownUnread` ⇒
    /// **rejected**, whereas `R2` is accepted.
    ///
    /// So the filtering power here is a **side effect of the classification
    /// axis (whether the projection reads it)**, not a function of ODF
    /// semantics (which family is referenced). This test pins that down as
    /// a fact, so it cannot be misread as "phantom references across
    /// families are always filtered out".
    #[test]
    fn filtering_power_comes_from_classification_axis_not_odf_semantics() {
        let styles = format!(
            "{}{}{}",
            clause9_paragraph_style("A", "1cm"),
            clause9_paragraph_style("B", "1cm"),
            clean_group_styles()
        );

        // R14: covered cells are determinate table-cell references, so a
        // paragraph-family operation accepts this document.
        let covered = clause9_content(
            "",
            &styles,
            &format!(
                "{CLEAN_GROUP_BODY}{}",
                concat!(
                    r#"<table:table table:name="Tbl"><table:table-row>"#,
                    r#"<table:table-cell><text:p>x</text:p></table:table-cell>"#,
                    r#"<table:covered-table-cell table:style-name="A"/>"#,
                    r#"<table:covered-table-cell table:style-name="B"/>"#,
                    r#"</table:table-row></table:table>"#
                )
            ),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &covered),
            Ok(1),
            "covered-cell references must be filtered by their table-cell family"
        );

        // R14-CONTROL: same shape but only 1 member hit => condition two < 2 => still accepted.
        let covered_control = clause9_content(
            "",
            &styles,
            &format!(
                "{CLEAN_GROUP_BODY}{}",
                concat!(
                    r#"<table:table table:name="Tbl"><table:table-row>"#,
                    r#"<table:table-cell><text:p>x</text:p></table:table-cell>"#,
                    r#"<table:covered-table-cell table:style-name="A"/>"#,
                    r#"</table:table-row></table:table>"#
                )
            ),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &covered_control),
            Ok(1),
            "negative control: hitting only 1 member must not trigger"
        );

        // R19: a span's class-names (KnownUnread + the list arm) => rejected,
        // while the same element's text:style-name (NodeRef, family text) => accepted.
        let span_class = clause9_content(
            "",
            &styles,
            &format!(
                r#"{CLEAN_GROUP_BODY}<text:p><text:span text:class-names="A B">z</text:span></text:p>"#
            ),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &span_class),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned()),
            "R19: same element and family as R2 but a different classification => different result"
        );
        let span_noderef = clause9_content(
            "",
            &styles,
            &format!(
                r#"<text:p text:style-name="A">a</text:p><text:p><text:span text:style-name="B">b</text:span></text:p>{CLEAN_GROUP_BODY}"#
            ),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &span_noderef),
            Ok(1),
            "R2: a span's text:style-name refers to the text family => filtered out"
        );
    }

    /// A counter-example showing that a carrier row genuinely carries weight
    /// even under a mixed hit.
    ///
    /// It is tempting to assume that any row sharing `NodeRef`'s family is
    /// automatically a carrier for condition one, so that hitting it always
    /// produces a visible user and it can **never** be the thing carrying
    /// weight under `c1 < 2 ∧ c2 ≥ 2` — that assumption is false.
    ///
    /// `c1` counts "members with a carrier-based user"; `c2` counts "members
    /// that are hit at all":
    ///
    /// * If both members are hit via a carrier row => `c1 = 2` => they group
    ///   => the gate does not trigger (this is the shape where the tempting
    ///   assumption above happens to hold);
    /// * If **one** member is hit via a carrier and the **other** via a
    ///   non-carrier => `c1 = 1 < 2`, `c2 = 2` => the gate **triggers**, and
    ///   the carrier row is what carries the weight — removing it alone
    ///   drops `c2` to 1.
    ///
    /// `text:h@text:style-name` was never exercised by any earlier fixture
    /// for this gate, which is why it is covered here explicitly: a
    /// hand-picked set of keys cannot see what it is missing.
    #[test]
    fn carrier_list_actually_matters_under_mixed_hits() {
        let styles = format!(
            "{}{}{}",
            clause9_paragraph_style("A", "1cm"),
            clause9_paragraph_style("B", "1cm"),
            clean_group_styles()
        );
        let section =
            r#"<text:section text:name="S1" text:style-name="B"><text:p>s</text:p></text:section>"#;

        // Mixed hit: A is hit via the carrier `text:h` (c1 = 1); B is hit via `text:section`.
        let mixed = clause9_content(
            "",
            &styles,
            &format!(r#"{CLEAN_GROUP_BODY}<text:h text:style-name="A">a</text:h>{section}"#),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &mixed),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned()),
            "the carrier row does carry weight here -- it is not incapable of doing so"
        );

        // Negative control 1: the **only** variable changed is removing the
        // carrier hit => c2 = 1 => does not trigger. Without this control,
        // the rejection above could just be caused by `text:section`.
        let without_carrier = clause9_content("", &styles, &format!("{CLEAN_GROUP_BODY}{section}"));
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &without_carrier),
            Ok(1)
        );

        // Negative control 2: both hits are via carriers => c1 = 2 => they
        // group => does not trigger. This confirms the tempting assumption
        // above is correct for the shape it considers -- what's wrong is
        // generalizing it to every shape.
        let both_on_carrier = clause9_content(
            "",
            &styles,
            &format!(
                r#"{CLEAN_GROUP_BODY}<text:h text:style-name="A">a</text:h><text:h text:style-name="B">b</text:h>"#
            ),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_op(), &both_on_carrier),
            Ok(2)
        );

        // The text-family dual: `text:span` is the carrier row for that family.
        let text_mixed = clause9_content(
            "",
            &format!(
                "{}{}{}{}",
                clause9_text_style("A", "1cm"),
                clause9_text_style("B", "1cm"),
                clause9_text_style("C", "0cm"),
                clause9_text_style("D", "0cm")
            ),
            concat!(
                r#"<text:p><text:span text:style-name="C">c</text:span><text:span text:style-name="D">d</text:span></text:p>"#,
                r#"<text:p><text:span text:style-name="A">a</text:span></text:p>"#,
                r#"<text:p loext:marker-style-name="B">b</text:p>"#
            ),
        );
        assert_eq!(
            measure_converge_source_metric(&converge_text_op(), &text_mixed),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned())
        );
    }

    fn converge_op() -> RepairOperation {
        RepairOperation::ConvergeDuplicateAutomaticStyles {
            style_family: StyleFamily::Paragraph,
        }
    }

    fn converge_text_op() -> RepairOperation {
        RepairOperation::ConvergeDuplicateAutomaticStyles {
            style_family: StyleFamily::Text,
        }
    }

    #[test]
    fn duplicate_group_users_converge_to_canonical_without_touching_definitions() {
        // P1/P2/P3 are byte-for-byte identical (only the name differs); all three have users.
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                para_style("P2"),
                para_style("P3")
            ),
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P2">b</text:p><text:p text:style-name="P3">c</text:p>"#,
        );
        // The metric is the number of references pointing at non-canonical styles (P2, P3).
        assert_eq!(
            measure_repair_metric(
                &converge_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap(),
            2
        );
        let execution = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &converge_op(),
            &control(),
        )
        .unwrap();
        assert_eq!((execution.metric.before, execution.metric.after), (2, 0));
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        // All users now point at the canonical style (the byte-order-smallest name, P1).
        assert_eq!(out.matches(r#"text:style-name="P1""#).count(), 3);
        assert!(!out.contains(r#"text:style-name="P2""#));
        assert!(!out.contains(r#"text:style-name="P3""#));
        // Q-3: all three definitions are **still present** (converge never deletes, so the document does not shrink).
        for name in ["P1", "P2", "P3"] {
            assert!(
                out.contains(&format!(r#"style:name="{name}""#)),
                "definition {name} must not be deleted"
            );
        }
        verify_repair_postconditions(
            &converge_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .unwrap();
    }

    #[test]
    fn group_with_only_one_member_having_users_is_excluded() {
        // P1 has a user, ORPHAN does not -- this falls in delete's scope, not converge's.
        let content = odt_content(
            &format!("{}{}", para_style("P1"), para_style("ORPHAN")),
            r#"<text:p text:style-name="P1">a</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(
                &converge_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn text_family_can_also_converge() {
        let content = odt_content(
            &format!("{}{}", text_style("T1"), text_style("T2")),
            r#"<text:p><text:span text:style-name="T1">a</text:span><text:span text:style-name="T2">b</text:span></text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(
                &converge_text_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap(),
            1
        );
        let execution = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &converge_text_op(),
            &control(),
        )
        .unwrap();
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert_eq!(out.matches(r#"text:style-name="T1""#).count(), 2);
        verify_repair_postconditions(
            &converge_text_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .unwrap();
    }

    #[test]
    fn preconditions_each_hold_independently() {
        // Clause 7: a group member referenced via an attribute the projection cannot read.
        let invisible = odt_content(
            &format!("{}{}", para_style("P1"), para_style("P2")),
            r#"<text:p text:style-name="P1" loext:marker-style-name="P2">a</text:p><text:p text:style-name="P2">b</text:p>"#,
        );
        let invisible = String::from_utf8(invisible)
            .unwrap()
            .replace(
                "xmlns:fo=",
                r#"xmlns:loext="urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0" xmlns:fo="#,
            )
            .into_bytes();
        assert_eq!(
            measure_repair_metric(
                &converge_op(),
                &invisible,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap_err()
            .diagnostic()
            .code,
            "REPAIR_REFERENCE_OUTSIDE_PROJECTION"
        );

        // Clause 8: a cross-family name collision (paragraph and text each have a T1).
        let collision = odt_content(
            &format!(
                r#"{}<style:style style:name="T1" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>{}"#,
                text_style("T1"),
                para_style("P1")
            ),
            r#"<text:p text:style-name="P1">a</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(
                &converge_op(),
                &collision,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap_err()
            .diagnostic()
            .code,
            "REPAIR_STYLE_NAME_FAMILY_COLLISION"
        );

        // Clause 3: a group member carries a style:map.
        let conditional_style = |name: &str| {
            format!(
                r#"<style:style style:name="{name}" style:family="paragraph"><style:map style:condition="ooow:cell-content()&gt;0" style:apply-style-name="Standard"/></style:style>"#
            )
        };
        let mapped = odt_content(
            &format!("{}{}", conditional_style("M1"), conditional_style("M2")),
            r#"<text:p text:style-name="M1">a</text:p><text:p text:style-name="M2">b</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(
                &converge_op(),
                &mapped,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap_err()
            .diagnostic()
            .code,
            "REPAIR_CONDITIONAL_STYLE_UNSUPPORTED"
        );

        // Clause 4: a group member's parent points at another automatic style.
        let chained = odt_content(
            &format!(
                "{}{}{}",
                para_style("BASEAUTO"),
                r#"<style:style style:name="D1" style:family="paragraph" style:parent-style-name="BASEAUTO"><style:paragraph-properties fo:margin-top="2cm"/></style:style>"#,
                r#"<style:style style:name="D2" style:family="paragraph" style:parent-style-name="BASEAUTO"><style:paragraph-properties fo:margin-top="2cm"/></style:style>"#
            ),
            r#"<text:p text:style-name="D1">a</text:p><text:p text:style-name="D2">b</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(
                &converge_op(),
                &chained,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap_err()
            .diagnostic()
            .code,
            "REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED"
        );
    }

    /// `converge`'s document-family precondition has the same shape as `delete`'s.
    ///
    /// Without this check, a non-text document would sail through the
    /// precondition (the duplicate-group set is empty, so it exits early)
    /// and would only fail at the postcondition stage once the projection
    /// rejects the family, surfacing as
    /// `REPAIR_POSTCONDITION_PROJECTION_FAILED` -- the same underlying fact
    /// (the document isn't text) taking two different paths depending on
    /// the operation.
    fn delete_table_cell_op() -> RepairOperation {
        RepairOperation::DeleteUnusedAutomaticStyles {
            style_family: StyleFamily::TableCell,
        }
    }

    /// Entry point 1: `measure_repair_metric` accepts `table-cell` (this
    /// flips an earlier rejection witness; the red case for this guarantee
    /// is adding the rejection arm back into `check_delete_preconditions()`).
    #[test]
    fn delete_accepts_table_cell_at_measure_entry_point() {
        let content = odt_content(&para_style("P1"), r#"<text:p text:style-name="P1"/>"#);
        let count = measure_repair_metric(
            &delete_table_cell_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &control(),
        )
        .expect("delete x table-cell is accepted at the measure entry point");
        assert_eq!(count, 0, "no table-cell definition in this document");
    }

    /// Entry point 2: `execute_repair_operation` accepts `table-cell`.
    #[test]
    fn delete_accepts_table_cell_at_execute_entry_point() {
        let content = odt_content(&para_style("P1"), r#"<text:p text:style-name="P1"/>"#);
        let execution = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &delete_table_cell_op(),
            &control(),
        )
        .expect("delete x table-cell is accepted at the execute entry point");
        assert_eq!((execution.metric.before, execution.metric.after), (0, 0));
    }

    /// Entry point 3: `verify_repair_postconditions` accepts `table-cell` --
    /// feeding it an execution result where nothing changed, all five
    /// postconditions must hold rather than being blocked by the family fence.
    #[test]
    fn delete_accepts_table_cell_at_verify_entry_point() {
        let content = odt_content(&para_style("P1"), r#"<text:p text:style-name="P1"/>"#);
        let op = delete_table_cell_op();
        let execution = RepairExecution {
            rewritten: vec![("content.xml".to_owned(), content.clone())],
            declared_parts: op.declared_parts(),
            metric: RepairMetric {
                name: op.metric_name().to_owned(),
                direction: op.metric_direction(),
                before: 0,
                after: 0,
            },
            renamed: Vec::new(),
        };
        verify_repair_postconditions(
            &op,
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .expect("delete x table-cell reaches and passes the postconditions on an unchanged output");
    }

    // ---- Rows 14/15/16: deliberate violations via an injected selection, identified by the shape of the `detail` field ----

    /// Three `table-cell` definitions: `A` is referenced by `table:table-cell`,
    /// `B` has no reference, and `C` is referenced only by
    /// `table:covered-table-cell`; there is also a `table`-family `Tbl` so
    /// the projection can be built.
    fn odt_table_cell_content(auto_styles: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:table="{TABLE_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"><office:automatic-styles>{auto_styles}</office:automatic-styles><office:body><office:text><table:table table:name="T1" table:style-name="Tbl"><table:table-column/><table:table-column/><table:table-row><table:table-cell table:style-name="A"><text:p>x</text:p></table:table-cell><table:covered-table-cell table:style-name="C"/></table:table-row></table:table></office:text></office:body></office:document-content>"#
        )
        .into_bytes()
    }

    fn cell_style(name: &str, padding: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="table-cell"><style:table-cell-properties fo:padding="{padding}"/></style:style>"#
        )
    }

    fn table_style() -> String {
        r#"<style:style style:name="Tbl" style:family="table"><style:table-properties table:align="left"/></style:style>"#.to_owned()
    }

    fn table_content(auto_styles: &str, rows: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:table="{TABLE_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"><office:automatic-styles>{auto_styles}</office:automatic-styles><office:body><office:text><table:table table:name="T1"><table:table-column/><table:table-column/>{rows}</table:table></office:text></office:body></office:document-content>"#
        )
        .into_bytes()
    }

    fn presentation_table_content(auto_styles: &str, table: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:table="{TABLE_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"><office:automatic-styles>{auto_styles}</office:automatic-styles><office:body><office:presentation>{table}</office:presentation></office:body></office:document-content>"#
        )
        .into_bytes()
    }

    fn converge_table_cell_op() -> RepairOperation {
        RepairOperation::ConvergeDuplicateAutomaticStyles {
            style_family: StyleFamily::TableCell,
        }
    }

    #[test]
    fn covered_cell_is_counted_and_rewritten_to_the_canonical_cell_style() {
        let styles = format!("{}{}", cell_style("C1", "0.1cm"), cell_style("C2", "0.1cm"));
        let content = table_content(
            &styles,
            concat!(
                r#"<table:table-row><table:table-cell table:style-name="C1"><text:p>a</text:p></table:table-cell><table:table-cell table:style-name="C2"><text:p>b</text:p></table:table-cell></table:table-row>"#,
                r#"<table:table-row><table:table-cell table:style-name="C1"><text:p>c</text:p></table:table-cell><table:covered-table-cell table:style-name="C2"/></table:table-row>"#
            ),
        );
        assert_eq!(
            measure_repair_metric(
                &converge_table_cell_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control(),
            )
            .unwrap(),
            2,
            "both ordinary and covered uses of C2 count toward the metric"
        );
        let execution = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &converge_table_cell_op(),
            &control(),
        )
        .unwrap();
        assert_eq!((execution.metric.before, execution.metric.after), (2, 0));
        let output = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(output.contains(r#"<table:covered-table-cell table:style-name="C1"/>"#));
        assert!(!output.contains(r#"table:style-name="C2""#));
        assert!(
            output.contains(r#"style:name="C2""#),
            "converge keeps definitions"
        );
    }

    #[test]
    fn presentation_cell_defaults_are_counted_and_rewritten() {
        let styles = format!("{}{}", cell_style("C1", "0.1cm"), cell_style("C2", "0.1cm"));
        let content = presentation_table_content(
            &styles,
            concat!(
                r#"<table:table><table:table-column table:default-cell-style-name="C1"/>"#,
                r#"<table:table-row table:default-cell-style-name="C2"><table:table-cell><text:p>x</text:p></table:table-cell></table:table-row>"#,
                r#"<table:table-row table:default-cell-style-name=""><table:table-cell table:style-name="C1"/></table:table-row></table:table>"#
            ),
        );
        let execution = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &converge_table_cell_op(),
            &control(),
        )
        .unwrap();
        assert_eq!((execution.metric.before, execution.metric.after), (1, 0));
        let output = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert_eq!(
            output
                .matches(r#"table:default-cell-style-name="C1""#)
                .count(),
            2
        );
        assert!(output.contains(r#"table:default-cell-style-name="""#));
        assert!(
            output.contains(r#"style:name="C2""#),
            "definitions are kept"
        );
    }

    #[test]
    fn presentation_empty_style_references_are_absent_to_repairs() {
        let styles = format!(
            "{}{}{}",
            cell_style("C1", "0.1cm"),
            cell_style("C2", "0.1cm"),
            cell_style("Orphan", "0.2cm")
        );
        let content = presentation_table_content(
            &styles,
            concat!(
                r#"<table:body table:paragraph-style-name=""/>"#,
                r#"<table:table table:style-name=""><table:table-column table:default-cell-style-name=""/>"#,
                r#"<table:table-row table:default-cell-style-name=""><table:covered-table-cell table:style-name=""/>"#,
                r#"<table:table-cell table:style-name="C1"><text:p text:style-name="" text:cond-style-name="">a<text:a text:style-name="" text:visited-style-name="">link</text:a></text:p></table:table-cell>"#,
                r#"<table:table-cell table:style-name="C2"><text:p>b</text:p></table:table-cell></table:table-row></table:table>"#,
            ),
        );
        let package_styles = format!(
            r#"<?xml version="1.0"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:table="{TABLE_NAMESPACE}"><office:styles><style:style style:name="NoList" style:family="paragraph" style:list-style-name="" style:master-page-name=""/><style:page-layout style:name="Layout"><style:page-layout-properties style:register-truth-ref-style-name=""/></style:page-layout><table:table-template table:name="Template"><table:body table:paragraph-style-name=""/></table:table-template></office:styles></office:document-styles>"#
        )
        .into_bytes();

        let (xot, document) = parse(&content, &control()).unwrap();
        assert_eq!(
            visible_users(&xot, document, StyleFamily::TableCell).get(""),
            None
        );

        let converge_operation = converge_table_cell_op();
        let convergence = execute_repair_operation(
            &content,
            &package_styles,
            &crate::package_update::ExtraParts::default(),
            &converge_operation,
            &control(),
        )
        .unwrap();
        verify_repair_postconditions(
            &converge_operation,
            &content,
            &package_styles,
            &crate::package_update::ExtraParts::default(),
            &convergence,
            &control(),
        )
        .unwrap();
        assert_eq!(
            (convergence.metric.before, convergence.metric.after),
            (1, 0)
        );
        let converged = String::from_utf8(convergence.rewritten[0].1.clone()).unwrap();
        assert!(converged.contains(r#"table:style-name="C1""#));
        assert!(!converged.contains(r#"table:style-name="C2""#));
        for empty in [
            r#"table:style-name="""#,
            r#"text:style-name="""#,
            r#"text:cond-style-name="""#,
            r#"text:visited-style-name="""#,
            r#"table:paragraph-style-name="""#,
            r#"table:default-cell-style-name="""#,
        ] {
            assert!(converged.contains(empty), "the operation changed {empty}");
        }

        let delete_operation = RepairOperation::DeleteUnusedAutomaticStyles {
            style_family: StyleFamily::TableCell,
        };
        let deletion = execute_repair_operation(
            &content,
            &package_styles,
            &crate::package_update::ExtraParts::default(),
            &delete_operation,
            &control(),
        )
        .unwrap();
        verify_repair_postconditions(
            &delete_operation,
            &content,
            &package_styles,
            &crate::package_update::ExtraParts::default(),
            &deletion,
            &control(),
        )
        .unwrap();
        assert_eq!((deletion.metric.before, deletion.metric.after), (1, 0));
        let deleted = String::from_utf8(deletion.rewritten[0].1.clone()).unwrap();
        assert!(!deleted.contains(r#"style:name="Orphan""#));
        assert!(deleted.contains(r#"table:style-name="""#));
    }

    #[test]
    fn presentation_row_default_is_a_delete_reference() {
        let styles = format!(
            "{}{}",
            cell_style("Kept", "0.1cm"),
            cell_style("Orphan", "0.2cm")
        );
        let content = presentation_table_content(
            &styles,
            r#"<table:table><table:table-row table:default-cell-style-name="Kept"><table:table-cell><text:p>x</text:p></table:table-cell></table:table-row></table:table>"#,
        );
        let operation = RepairOperation::DeleteUnusedAutomaticStyles {
            style_family: StyleFamily::TableCell,
        };
        let execution = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &operation,
            &control(),
        )
        .unwrap();
        assert_eq!((execution.metric.before, execution.metric.after), (1, 0));
        let output = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(output.contains(r#"style:name="Kept""#));
        assert!(!output.contains(r#"style:name="Orphan""#));
        assert!(output.contains(r#"table:default-cell-style-name="Kept""#));
    }

    fn row_style(name: &str, height: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="table-row"><style:table-row-properties style:row-height="{height}"/></style:style>"#
        )
    }

    fn converge_row_op() -> RepairOperation {
        RepairOperation::ConvergeDuplicateAutomaticStyles {
            style_family: StyleFamily::TableRow,
        }
    }

    fn delete_row_op() -> RepairOperation {
        RepairOperation::DeleteUnusedAutomaticStyles {
            style_family: StyleFamily::TableRow,
        }
    }

    #[test]
    fn table_row_family_is_accepted_counted_rewritten_and_deleted() {
        assert_eq!(
            StyleFamily::TableRow.carriers(),
            &[
                (TABLE_NAMESPACE, "table-row"),
                (TABLE_NAMESPACE, "style-name")
            ]
        );
        let duplicate_styles = format!("{}{}", row_style("R1", "0.5cm"), row_style("R2", "0.5cm"));
        let duplicate_content = table_content(
            &duplicate_styles,
            concat!(
                r#"<table:table-row table:style-name="R1"><table:table-cell><text:p>a</text:p></table:table-cell></table:table-row>"#,
                r#"<table:table-row table:style-name="R2"><table:table-cell><text:p>b</text:p></table:table-cell></table:table-row>"#
            ),
        );
        let converged = execute_repair_operation(
            &duplicate_content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &converge_row_op(),
            &control(),
        )
        .unwrap();
        assert_eq!((converged.metric.before, converged.metric.after), (1, 0));
        let output = String::from_utf8(converged.rewritten[0].1.clone()).unwrap();
        assert_eq!(output.matches(r#"table:style-name="R1""#).count(), 2);

        let delete_content = table_content(
            &format!(
                "{}{}",
                row_style("R_USED", "0.5cm"),
                row_style("R_UNUSED", "1cm")
            ),
            r#"<table:table-row table:style-name="R_USED"><table:table-cell><text:p>a</text:p></table:table-cell></table:table-row>"#,
        );
        let deleted = execute_repair_operation(
            &delete_content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &delete_row_op(),
            &control(),
        )
        .unwrap();
        assert_eq!((deleted.metric.before, deleted.metric.after), (1, 0));
        let output = String::from_utf8(deleted.rewritten[0].1.clone()).unwrap();
        assert!(output.contains(r#"style:name="R_USED""#));
        assert!(!output.contains(r#"style:name="R_UNUSED""#));
    }

    fn column_style(name: &str, width: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="table-column"><style:table-column-properties style:column-width="{width}"/></style:style>"#
        )
    }

    fn converge_column_op() -> RepairOperation {
        RepairOperation::ConvergeDuplicateAutomaticStyles {
            style_family: StyleFamily::TableColumn,
        }
    }

    fn delete_column_op() -> RepairOperation {
        RepairOperation::DeleteUnusedAutomaticStyles {
            style_family: StyleFamily::TableColumn,
        }
    }

    /// A text document with one table whose column declarations are
    /// `columns`; `table:name` deliberately differs from every style name.
    fn column_table_content(auto_styles: &str, columns: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:table="{TABLE_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:loext="urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0"><office:automatic-styles>{auto_styles}</office:automatic-styles><office:body><office:text><table:table table:name="ColumnWitness">{columns}<table:table-row><table:table-cell><text:p>a</text:p></table:table-cell><table:table-cell><text:p>b</text:p></table:table-cell><table:table-cell><text:p>c</text:p></table:table-cell><table:table-cell><text:p>d</text:p></table:table-cell><table:table-cell><text:p>e</text:p></table:table-cell></table:table-row></table:table></office:text></office:body></office:document-content>"#
        )
        .into_bytes()
    }

    /// Runs one repair the way the engine does: execute, then verify the
    /// postconditions. A refusal at either stage leaves the document as it
    /// was, and so does a run whose metric did not improve.
    fn pipeline_step(
        content: &[u8],
        operation: &RepairOperation,
    ) -> (Vec<u8>, Result<RepairMetric>) {
        let extra = crate::package_update::ExtraParts::default();
        let execution = match execute_repair_operation(
            content,
            &minimal_styles(),
            &extra,
            operation,
            &control(),
        ) {
            Ok(execution) => execution,
            Err(error) => return (content.to_vec(), Err(error)),
        };
        if let Err(error) = verify_repair_postconditions(
            operation,
            content,
            &minimal_styles(),
            &extra,
            &execution,
            &control(),
        ) {
            return (content.to_vec(), Err(error));
        }
        let metric = execution.metric;
        if !metric.direction.improved(metric.before, metric.after) {
            return (content.to_vec(), Ok(metric));
        }
        (execution.rewritten[0].1.clone(), Ok(metric))
    }

    /// Every `table:style-name` on a column element of any namespace names a
    /// `style:style` defined in `office:automatic-styles`.
    fn undefined_column_references(content: &[u8]) -> Vec<String> {
        let (xot, document) = parse(content, &control()).unwrap();
        let defined: BTreeSet<&str> = xot
            .descendants(document)
            .filter(|node| is_element(&xot, *node, STYLE_NAMESPACE, "style"))
            .filter_map(|node| attribute(&xot, node, STYLE_NAMESPACE, "name"))
            .collect();
        xot.descendants(document)
            .filter(|node| {
                xot.element(*node)
                    .is_some_and(|element| xot.name_ns_str(element.name()).0 == "table-column")
            })
            .filter_map(|node| attribute(&xot, node, TABLE_NAMESPACE, "style-name"))
            .filter(|name| !defined.contains(name))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn table_column_family_is_accepted_counted_rewritten_and_deleted() {
        assert_eq!(StyleFamily::TableColumn.as_str(), "table-column");
        assert_eq!(
            StyleFamily::TableColumn.carriers(),
            &[
                (TABLE_NAMESPACE, "table-column"),
                (TABLE_NAMESPACE, "style-name")
            ]
        );
        // `C1`, `C2`, and `C4` differ only in name; `C3` has another width.
        let styles = format!(
            "{}{}{}{}",
            column_style("C1", "2cm"),
            column_style("C2", "2cm"),
            column_style("C3", "3cm"),
            column_style("C4", "2cm")
        );
        let columns = |second: &str, fourth: &str| {
            format!(
                r#"<table:table-column table:style-name="C1"/><table:table-column table:style-name="{second}" table:number-columns-repeated="2"/><table:table-column table:style-name="C3"/><table:table-column table:style-name="{fourth}"/>"#
            )
        };
        let content = column_table_content(&styles, &columns("C2", "C4"));

        let (converged, outcome) = pipeline_step(&content, &converge_column_op());
        let metric = outcome.unwrap();
        assert_eq!(
            (metric.before, metric.after),
            (2, 0),
            "the repeated column is one carrier, and C4's column is the other"
        );
        // Only the two non-canonical column carriers changed: the output is
        // the input with exactly those two values replaced.
        let expected = column_table_content(&styles, &columns("C1", "C1"));
        let (expected_xot, expected_document) = parse(&expected, &control()).unwrap();
        assert_eq!(
            String::from_utf8(converged.clone()).unwrap(),
            String::from_utf8(serialize(&expected_xot, expected_document, &control()).unwrap())
                .unwrap()
        );

        let (deleted, outcome) = pipeline_step(&converged, &delete_column_op());
        let metric = outcome.unwrap();
        assert_eq!((metric.before, metric.after), (2, 0));
        let output = String::from_utf8(deleted.clone()).unwrap();
        assert!(output.contains(r#"style:name="C1""#));
        assert!(output.contains(r#"style:name="C3""#));
        assert!(!output.contains(r#"style:name="C2""#));
        assert!(!output.contains(r#"style:name="C4""#));
        assert!(output.contains(r#"table:number-columns-repeated="2""#));
        assert_eq!(undefined_column_references(&deleted), Vec::<String>::new());
    }

    /// A `loext:table-column` is not a carrier, but it may still name a
    /// non-canonical member of a duplicate group. Converging and then
    /// deleting must never leave it naming an undefined style.
    ///
    /// What holds it today: convergence refuses the source outright because
    /// a group member is named from a position the projection cannot read,
    /// so nothing is rewritten; deletion then removes only the true orphan,
    /// because its reference scan is family-blind and still sees `C2` on the
    /// extension column.
    #[test]
    fn extension_column_naming_a_duplicate_member_never_ends_up_dangling() {
        let styles = format!(
            "{}{}{}",
            column_style("C1", "2cm"),
            column_style("C2", "2cm"),
            column_style("Orphan", "4cm")
        );
        let content = column_table_content(
            &styles,
            concat!(
                r#"<table:table-column table:style-name="C1" table:number-columns-repeated="2"/>"#,
                r#"<table:table-column table:style-name="C2" table:number-columns-repeated="3"/>"#,
                r#"<loext:table-column table:style-name="C2"/>"#
            ),
        );
        assert_eq!(undefined_column_references(&content), Vec::<String>::new());

        let (after_converge, converge_outcome) = pipeline_step(&content, &converge_column_op());
        let (after_delete, delete_outcome) = pipeline_step(&after_converge, &delete_column_op());
        let delete_metric = delete_outcome.unwrap();

        // The invariant itself, independent of which layer enforces it.
        assert_eq!(
            undefined_column_references(&after_delete),
            Vec::<String>::new(),
            "no column of any namespace may name an undefined style"
        );
        // Which layer enforced it.
        assert_eq!(
            converge_outcome.unwrap_err().diagnostic().code,
            "REPAIR_REFERENCE_OUTSIDE_PROJECTION",
            "convergence must refuse the source"
        );
        assert_eq!(after_converge, content, "a refused step changes nothing");
        assert_eq!(
            (delete_metric.before, delete_metric.after),
            (1, 0),
            "deletion removes the one true orphan and nothing else"
        );
        let output = String::from_utf8(after_delete).unwrap();
        assert!(!output.contains(r#"style:name="Orphan""#));
        assert!(output.contains(r#"style:name="C1""#));
        assert!(output.contains(r#"style:name="C2""#));
        assert!(output.contains(r#"<loext:table-column table:style-name="C2"/>"#));
    }

    const TEST_LOEXT_NAMESPACE: &str =
        "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0";

    fn table_family_style(name: &str, width: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="table"><style:table-properties style:width="{width}" table:align="left"/></style:style>"#
        )
    }

    fn converge_table_op() -> RepairOperation {
        RepairOperation::ConvergeDuplicateAutomaticStyles {
            style_family: StyleFamily::Table,
        }
    }

    fn delete_table_op() -> RepairOperation {
        RepairOperation::DeleteUnusedAutomaticStyles {
            style_family: StyleFamily::Table,
        }
    }

    /// A text document whose body is `body`; the table and extension
    /// namespaces are declared on the root.
    fn table_family_content(auto_styles: &str, body: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:table="{TABLE_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:loext="{TEST_LOEXT_NAMESPACE}"><office:automatic-styles>{auto_styles}</office:automatic-styles><office:body><office:text>{body}</office:text></office:body></office:document-content>"#
        )
        .into_bytes()
    }

    /// One `table:table` whose `table:name` is `name` and whose
    /// `table:style-name` is `style`.
    fn named_table(name: &str, style: &str) -> String {
        format!(
            r#"<table:table table:name="{name}" table:style-name="{style}"><table:table-column/><table:table-row><table:table-cell><text:p>cell</text:p></table:table-cell></table:table-row></table:table>"#
        )
    }

    /// Every `table:name` in document order, with its element's namespace
    /// and local name.
    fn table_names(content: &[u8]) -> Vec<(String, String, String)> {
        let (xot, document) = parse(content, &control()).unwrap();
        xot.descendants(document)
            .filter_map(|node| {
                let element = xot.element(node)?;
                let (local, namespace) = xot.name_ns_str(element.name());
                attribute(&xot, node, TABLE_NAMESPACE, "name")
                    .map(|name| (namespace.to_owned(), local.to_owned(), name.to_owned()))
            })
            .collect()
    }

    /// Every `table:style-name` value, on any element, that names no
    /// `style:style` defined in the document.
    fn undefined_table_style_references(content: &[u8]) -> Vec<String> {
        let (xot, document) = parse(content, &control()).unwrap();
        let defined: BTreeSet<&str> = xot
            .descendants(document)
            .filter(|node| is_element(&xot, *node, STYLE_NAMESPACE, "style"))
            .filter_map(|node| attribute(&xot, node, STYLE_NAMESPACE, "name"))
            .collect();
        xot.descendants(document)
            .filter_map(|node| attribute(&xot, node, TABLE_NAMESPACE, "style-name"))
            .filter(|name| !defined.contains(name))
            .map(str::to_owned)
            .collect()
    }

    /// The real-world shape: generators name each automatic `table` style
    /// after its table, so every table's `table:name` equals a style name.
    /// Convergence rewrites only `table:table/@table:style-name`; deletion
    /// then removes the definitions left without users, although each is
    /// still spelled in its table's name.
    #[test]
    fn tables_named_after_their_styles_converge_and_their_orphans_are_deleted() {
        assert_eq!(StyleFamily::Table.as_str(), "table");
        assert_eq!(
            StyleFamily::Table.carriers(),
            &[(TABLE_NAMESPACE, "table"), (TABLE_NAMESPACE, "style-name")]
        );
        // Identical except for their names.
        let styles = format!(
            "{}{}{}",
            table_family_style("Table1", "10cm"),
            table_family_style("Table2", "10cm"),
            table_family_style("Table3", "10cm")
        );
        let body = |second: &str, third: &str| {
            format!(
                "{}{}{}",
                named_table("Table1", "Table1"),
                named_table("Table2", second),
                named_table("Table3", third)
            )
        };
        let content = table_family_content(&styles, &body("Table2", "Table3"));
        let names = table_names(&content);
        assert_eq!(
            names
                .iter()
                .map(|(_, _, name)| name.as_str())
                .collect::<Vec<_>>(),
            ["Table1", "Table2", "Table3"]
        );

        let (converged, outcome) = pipeline_step(&content, &converge_table_op());
        let metric = outcome.unwrap();
        assert_eq!((metric.before, metric.after), (2, 0));
        // The output is the input with exactly the two non-canonical
        // `table:style-name` values replaced.
        let expected = table_family_content(&styles, &body("Table1", "Table1"));
        let (expected_xot, expected_document) = parse(&expected, &control()).unwrap();
        assert_eq!(
            String::from_utf8(converged.clone()).unwrap(),
            String::from_utf8(serialize(&expected_xot, expected_document, &control()).unwrap())
                .unwrap()
        );
        assert_eq!(
            table_names(&converged),
            names,
            "convergence leaves every table:name as it was"
        );

        let (deleted, outcome) = pipeline_step(&converged, &delete_table_op());
        let metric = outcome.unwrap();
        assert_eq!(
            (metric.before, metric.after),
            (2, 0),
            "Table2 and Table3 are named only by their tables' names"
        );
        let output = String::from_utf8(deleted.clone()).unwrap();
        assert!(output.contains(r#"style:name="Table1""#));
        assert!(!output.contains(r#"style:name="Table2""#));
        assert!(!output.contains(r#"style:name="Table3""#));
        assert_eq!(table_names(&deleted), names);
        assert_eq!(
            undefined_table_style_references(&deleted),
            Vec::<String>::new()
        );
    }

    /// A reference to a group member from a position other than
    /// `table:table/@table:name` still counts. The position chosen is
    /// `loext:table/@table:style-name`: a real style reference, classified as
    /// known and unread, so the projection cannot see a rewrite there.
    #[test]
    fn a_real_reference_outside_the_table_name_still_blocks_both_operations() {
        let extension = r#"<loext:table table:style-name="Table2"/>"#;
        let styles = format!(
            "{}{}",
            table_family_style("Table1", "10cm"),
            table_family_style("Table2", "10cm")
        );
        let tables = format!(
            "{}{}",
            named_table("Table1", "Table1"),
            named_table("Table2", "Table2")
        );

        let source = table_family_content(&styles, &format!("{tables}{extension}"));
        let (after, outcome) = pipeline_step(&source, &converge_table_op());
        assert_eq!(
            outcome.unwrap_err().diagnostic().code,
            "REPAIR_REFERENCE_OUTSIDE_PROJECTION"
        );
        assert_eq!(after, source, "a refused step changes nothing");
        // Control: the same source without the extension table converges.
        let (_, outcome) = pipeline_step(
            &table_family_content(&styles, &tables),
            &converge_table_op(),
        );
        let metric = outcome.unwrap();
        assert_eq!((metric.before, metric.after), (1, 0));

        // Deletion on the converged shape, plus one true orphan.
        let styles = format!("{styles}{}", table_family_style("TableOrphan", "4cm"));
        let converged = format!(
            "{}{}",
            named_table("Table1", "Table1"),
            named_table("Table2", "Table1")
        );
        let source = table_family_content(&styles, &format!("{converged}{extension}"));
        let (deleted, outcome) = pipeline_step(&source, &delete_table_op());
        let metric = outcome.unwrap();
        assert_eq!((metric.before, metric.after), (1, 0));
        let output = String::from_utf8(deleted.clone()).unwrap();
        assert!(!output.contains(r#"style:name="TableOrphan""#));
        assert!(
            output.contains(r#"style:name="Table2""#),
            "the extension table still names Table2"
        );
        assert_eq!(
            undefined_table_style_references(&deleted),
            Vec::<String>::new()
        );
        // Control: without the extension table, Table2 goes too.
        let (deleted, outcome) = pipeline_step(
            &table_family_content(&styles, &converged),
            &delete_table_op(),
        );
        let metric = outcome.unwrap();
        assert_eq!((metric.before, metric.after), (2, 0));
        assert!(
            !String::from_utf8(deleted)
                .unwrap()
                .contains(r#"style:name="Table2""#)
        );
    }

    /// Only `table:table` is exempt. `table:name` on any other element —
    /// here `loext:table`, which the projection's classification also lists
    /// as not a reference — still counts as a possible reference at both
    /// sites.
    #[test]
    fn a_table_name_on_another_element_still_counts_at_both_sites() {
        assert_eq!(
            crate::projection::classify_reference(
                "content.xml",
                (TEST_LOEXT_NAMESPACE, "table"),
                (TABLE_NAMESPACE, "name"),
            ),
            Some(crate::projection::RefClass::NotAReference),
            "the exemption is deliberately narrower than the classification"
        );
        let extension = r#"<loext:table table:name="Table2"/>"#;
        let styles = format!(
            "{}{}",
            table_family_style("Table1", "10cm"),
            table_family_style("Table2", "10cm")
        );
        // The OASIS tables are named `First` and `Second`, so the extension
        // element is the only place `Table2` could be referenced from.
        let tables = format!(
            "{}{}",
            named_table("First", "Table1"),
            named_table("Second", "Table2")
        );

        let source = table_family_content(&styles, &format!("{tables}{extension}"));
        let (after, outcome) = pipeline_step(&source, &converge_table_op());
        assert_eq!(
            outcome.unwrap_err().diagnostic().code,
            "REPAIR_REFERENCE_OUTSIDE_PROJECTION"
        );
        assert_eq!(after, source);
        let (_, outcome) = pipeline_step(
            &table_family_content(&styles, &tables),
            &converge_table_op(),
        );
        let metric = outcome.unwrap();
        assert_eq!((metric.before, metric.after), (1, 0), "control");

        let styles = format!("{styles}{}", table_family_style("TableOrphan", "4cm"));
        let converged = format!(
            "{}{}",
            named_table("First", "Table1"),
            named_table("Second", "Table1")
        );
        let source = table_family_content(&styles, &format!("{converged}{extension}"));
        let (deleted, outcome) = pipeline_step(&source, &delete_table_op());
        let metric = outcome.unwrap();
        assert_eq!((metric.before, metric.after), (1, 0));
        let output = String::from_utf8(deleted).unwrap();
        assert!(!output.contains(r#"style:name="TableOrphan""#));
        assert!(output.contains(r#"style:name="Table2""#));
        let (_, outcome) = pipeline_step(
            &table_family_content(&styles, &converged),
            &delete_table_op(),
        );
        let metric = outcome.unwrap();
        assert_eq!((metric.before, metric.after), (2, 0), "control");
    }

    /// The reference scan is family-blind, so the `table:name` exemption
    /// reaches every family deletion accepts: a paragraph style that shares
    /// its name with a table, and that nothing else names, is deleted.
    #[test]
    fn a_paragraph_style_named_only_by_a_table_name_is_deleted() {
        let content = table_family_content(
            &format!("{}{}", para_style("P1"), para_style("Table1")),
            r#"<text:p text:style-name="P1">a</text:p><table:table table:name="Table1"><table:table-column/><table:table-row><table:table-cell><text:p text:style-name="P1">b</text:p></table:table-cell></table:table-row></table:table>"#,
        );
        let (deleted, outcome) = pipeline_step(&content, &delete_op());
        let metric = outcome.unwrap();
        assert_eq!((metric.before, metric.after), (1, 0));
        let output = String::from_utf8(deleted).unwrap();
        assert!(output.contains(r#"style:name="P1""#));
        assert!(!output.contains(r#"style:name="Table1""#));
        assert!(output.contains(r#"table:name="Table1""#));
    }

    /// `referenced_tokens()` skips exactly two positions, and neither is a
    /// reference carrier that `P-5` scans; otherwise `P-5` could flag the
    /// operation's own correct deletion (see `deleted_styles_still_referenced`).
    #[test]
    fn referenced_tokens_skips_no_reference_carrier() {
        use crate::projection::{RefClass, classify_reference, content_reference_carriers};
        let carriers = content_reference_carriers();
        for (element, attribute) in [
            ((STYLE_NAMESPACE, "style"), (STYLE_NAMESPACE, "name")),
            ((TABLE_NAMESPACE, "table"), (TABLE_NAMESPACE, "name")),
        ] {
            assert!(
                !carriers.contains(&(element.0, element.1, attribute.0, attribute.1)),
                "{element:?}@{attribute:?} is skipped by the scan and must not be a P-5 carrier"
            );
        }
        assert_eq!(
            classify_reference(
                "content.xml",
                (TABLE_NAMESPACE, "table"),
                (TABLE_NAMESPACE, "name")
            ),
            Some(RefClass::NotAReference)
        );

        let content = table_family_content(
            &table_family_style("Declared", "1cm"),
            concat!(
                r#"<table:table table:name="OwnName" table:style-name="StyleRef"/>"#,
                r#"<loext:table table:name="ExtensionName" table:style-name="ExtensionRef"/>"#
            ),
        );
        let (xot, document) = parse(&content, &control()).unwrap();
        let tokens = referenced_tokens(&xot, document);
        for skipped in ["Declared", "OwnName"] {
            assert!(!tokens.contains(skipped), "{skipped} must be skipped");
        }
        for counted in ["StyleRef", "ExtensionName", "ExtensionRef"] {
            assert!(tokens.contains(counted), "{counted} must be counted");
        }
    }

    fn print_row_diagnostic_detail(row: u32, error: &PackageError) {
        let diagnostic = error.diagnostic();
        let detail = diagnostic
            .detail
            .as_ref()
            .map(|d| format!("{:?}", d))
            .unwrap_or_else(|| "null".to_owned());
        println!(
            "ROW-DIAGNOSTIC-DETAIL {{\"row\": {row}, \"code\": \"{}\", \"detail\": {detail}}}",
            diagnostic.code
        );
    }

    /// Row 14: the injected selection includes `A`, which is referenced by
    /// `table:table-cell` => `P-1` blocks before `P-2` runs, producing
    /// `REPAIR_POSTCONDITION_DANGLING_REFERENCE` with **no** detail (the
    /// `P-1` arm is raised via `repair_error()`).
    #[test]
    fn row14_injected_deletion_of_cell_referenced_style_blocked_by_p1_without_detail() {
        let full = format!(
            "{}{}{}{}",
            table_style(),
            cell_style("A", "0.1cm"),
            cell_style("B", "0.2cm"),
            cell_style("C", "0.3cm")
        );
        let sabotaged = format!("{}{}", table_style(), cell_style("C", "0.3cm")); // both A and B are deleted
        let error = verify_delete_postconditions_with_selection(
            &odt_table_cell_content(&full),
            &minimal_styles(),
            &odt_table_cell_content(&sabotaged),
            StyleFamily::TableCell,
            &control(),
            select_named_automatic_styles(&["A", "B"]),
        )
        .unwrap_err();
        print_row_diagnostic_detail(14, &error);
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_DANGLING_REFERENCE"
        );
        assert!(
            error.diagnostic().detail.is_none(),
            "P-1 emits no detail; a detail means P-5 answered instead"
        );
    }

    /// Row 15: the orphan `B` is correctly deleted, but the retained `A` is
    /// tampered with (a comment is inserted -- invisible to the projection
    /// but visible to the ledger) => `P-3` blocks, with
    /// `REPAIR_POSTCONDITION_STYLE_MODIFIED`.
    #[test]
    fn row15_tampering_with_kept_definition_blocked_by_p3() {
        let full = format!(
            "{}{}{}{}",
            table_style(),
            cell_style("A", "0.1cm"),
            cell_style("B", "0.2cm"),
            cell_style("C", "0.3cm")
        );
        let tampered_a = r#"<style:style style:name="A" style:family="table-cell"><!-- tampered --><style:table-cell-properties fo:padding="0.1cm"/></style:style>"#;
        let sabotaged = format!(
            "{}{}{}",
            table_style(),
            tampered_a,
            cell_style("C", "0.3cm")
        );
        let error = verify_delete_postconditions(
            &odt_table_cell_content(&full),
            &minimal_styles(),
            &odt_table_cell_content(&sabotaged),
            StyleFamily::TableCell,
            &control(),
        )
        .unwrap_err();
        print_row_diagnostic_detail(15, &error);
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_STYLE_MODIFIED"
        );
    }

    /// Row 16: the injected selection includes `C`, which is referenced only
    /// by a covered cell. Covered cells are now visible table-cell carriers,
    /// so the first dangling-reference postcondition blocks the deletion.
    #[test]
    fn row16_injected_deletion_of_covered_cell_exclusive_style_blocked_by_p1() {
        let full = format!(
            "{}{}{}{}",
            table_style(),
            cell_style("A", "0.1cm"),
            cell_style("B", "0.2cm"),
            cell_style("C", "0.3cm")
        );
        let sabotaged = format!("{}{}", table_style(), cell_style("A", "0.1cm")); // B (a genuine orphan) and C are both deleted
        let error = verify_delete_postconditions_with_selection(
            &odt_table_cell_content(&full),
            &minimal_styles(),
            &odt_table_cell_content(&sabotaged),
            StyleFamily::TableCell,
            &control(),
            select_named_automatic_styles(&["B", "C"]),
        )
        .unwrap_err();
        print_row_diagnostic_detail(16, &error);
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_DANGLING_REFERENCE"
        );
        assert!(
            error.diagnostic().detail.is_none(),
            "the visible-carrier postcondition reports no locator detail"
        );
    }

    #[test]
    fn converge_rejects_non_text_document_at_precondition_stage() {
        let styles = minimal_styles();
        let spreadsheet = format!(
            r#"<?xml version="1.0"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}"><office:body><office:spreadsheet/></office:body></office:document-content>"#
        );
        for op in [converge_op(), converge_text_op()] {
            assert_eq!(
                measure_repair_metric(
                    &op,
                    spreadsheet.as_bytes(),
                    &minimal_styles(),
                    &crate::package_update::ExtraParts::default(),
                    &control()
                )
                .unwrap_err()
                .diagnostic()
                .code,
                "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED"
            );
            assert_eq!(
                execute_repair_operation(
                    spreadsheet.as_bytes(),
                    &styles,
                    &crate::package_update::ExtraParts::default(),
                    &op,
                    &control()
                )
                .unwrap_err()
                .diagnostic()
                .code,
                "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED",
                "the rejection must happen at the precondition stage, not the postcondition"
            );
        }
    }

    #[test]
    fn q5_blocks_wrong_convergence_target_that_q1_through_q4_all_allow() {
        // P1, P2, and P3 are byte-identical and all have users; the canonical
        // style is P1. The fabricated execution changes P3's user to **P2**
        // instead (same group, but not canonical).
        // Q-1 (no dangling references), Q-2 (computed styles are equal,
        // since all three are byte-equivalent), Q-3 (definitions untouched),
        // and Q-4 (the rewritten attribute really is the carrier's
        // text:style-name and the old value was a group member) **all
        // pass**. Only Q-5 catches it.
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                para_style("P2"),
                para_style("P3")
            ),
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P2">b</text:p><text:p text:style-name="P3">c</text:p>"#,
        );
        let sabotaged = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                para_style("P2"),
                para_style("P3")
            ),
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P2">b</text:p><text:p text:style-name="P2">c</text:p>"#,
        );
        let execution = RepairExecution {
            rewritten: vec![("content.xml".to_owned(), sabotaged)],
            declared_parts: vec!["content.xml".to_owned()],
            metric: RepairMetric {
                name: "nonCanonicalDuplicateStyleReferences".to_owned(),
                direction: MetricDirection::Decreasing,
                before: 2,
                after: 1,
            },
            renamed: Vec::new(),
        };
        let error = verify_repair_postconditions(
            &converge_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_MISMATCH"
        );
    }

    #[test]
    fn q3_blocks_changes_to_style_definitions() {
        let content = odt_content(
            &format!("{}{}", para_style("P1"), para_style("P2")),
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P2">b</text:p>"#,
        );
        // The convergence itself is correct, but the fabricated output also
        // edits P2's definition along the way — Q-3 must catch this.
        let sabotaged = odt_content(
            &format!(
                "{}{}",
                para_style("P1"),
                r#"<style:style style:name="P2" style:family="paragraph"><style:paragraph-properties fo:margin-top="9cm"/></style:style>"#
            ),
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P1">b</text:p>"#,
        );
        let execution = RepairExecution {
            rewritten: vec![("content.xml".to_owned(), sabotaged)],
            declared_parts: vec!["content.xml".to_owned()],
            metric: RepairMetric {
                name: "nonCanonicalDuplicateStyleReferences".to_owned(),
                direction: MetricDirection::Decreasing,
                before: 1,
                after: 0,
            },
            renamed: Vec::new(),
        };
        assert_eq!(
            verify_repair_postconditions(
                &converge_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &execution,
                &control()
            )
            .unwrap_err()
            .diagnostic()
            .code,
            "REPAIR_POSTCONDITION_STYLE_MODIFIED"
        );
    }

    #[test]
    fn q4_blocks_rewrites_of_non_target_nodes() {
        // KEEP's content differs from both P1 and P2, so it does not belong
        // to any duplicate group.
        let keep = r#"<style:style style:name="KEEP" style:family="paragraph"><style:paragraph-properties fo:margin-top="7cm"/></style:style>"#;
        let content = odt_content(
            &format!("{}{}{}", para_style("P1"), para_style("P2"), keep),
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P2">b</text:p><text:p text:style-name="KEEP">c</text:p>"#,
        );
        // The convergence itself is correct, but the fabricated output also
        // rewrites KEEP, which is not part of any group — Q-4 must catch
        // this.
        let sabotaged = odt_content(
            &format!("{}{}{}", para_style("P1"), para_style("P2"), keep),
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P1">b</text:p><text:p text:style-name="P1">c</text:p>"#,
        );
        let execution = RepairExecution {
            rewritten: vec![("content.xml".to_owned(), sabotaged)],
            declared_parts: vec!["content.xml".to_owned()],
            metric: RepairMetric {
                name: "nonCanonicalDuplicateStyleReferences".to_owned(),
                direction: MetricDirection::Decreasing,
                before: 1,
                after: 0,
            },
            renamed: Vec::new(),
        };
        assert_eq!(
            verify_repair_postconditions(
                &converge_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &execution,
                &control()
            )
            .unwrap_err()
            .diagnostic()
            .code,
            "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"
        );
    }

    #[test]
    fn converge_and_delete_can_be_chained_into_a_shrinking_pipeline() {
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                para_style("P2"),
                para_style("P3")
            ),
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P2">b</text:p><text:p text:style-name="P3">c</text:p>"#,
        );
        // Step one: converge — P2 and P3 lose their users, but their
        // definitions remain.
        let converged = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &converge_op(),
            &control(),
        )
        .unwrap();
        let after_converge = converged.rewritten[0].1.clone();
        assert_eq!(
            measure_repair_metric(
                &delete_op(),
                &after_converge,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap(),
            2,
            "convergence should have produced two orphaned styles"
        );
        // Step two: delete — the orphaned styles are removed.
        let deleted = execute_repair_operation(
            &after_converge,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &delete_op(),
            &control(),
        )
        .unwrap();
        let out = String::from_utf8(deleted.rewritten[0].1.clone()).unwrap();
        assert!(out.contains(r#"style:name="P1""#));
        assert!(!out.contains(r#"style:name="P2""#) && !out.contains(r#"style:name="P3""#));
        assert!(
            deleted.rewritten[0].1.len() < content.len(),
            "the document should only actually shrink after both steps"
        );
        verify_repair_postconditions(
            &delete_op(),
            &after_converge,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &deleted,
            &control(),
        )
        .unwrap();
    }

    #[test]
    fn clause7_projection_is_blind_to_invisible_references() {
        // Regression test: proves that clause 7 is not redundant.
        //
        // Construction: P2 is targeted by both a visible reference (text:p's
        // text:style-name) and an **invisible** one (loext:marker-style-name).
        let loext = "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0";
        let with_loext = |body: &str| {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:loext="{loext}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"><office:automatic-styles>{}{}</office:automatic-styles><office:body><office:text>{body}</office:text></office:body></office:document-content>"#,
                para_style("P1"),
                para_style("P2")
            )
            .into_bytes()
        };
        let content = with_loext(
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P2" loext:marker-style-name="P2">b</text:p>"#,
        );
        // Output of "only rewrite references the projection can see" — the
        // invisible one still points at P2.
        let partial = with_loext(
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P1" loext:marker-style-name="P2">b</text:p>"#,
        );

        // Load-bearing assertion: `Q-1`/`Q-2` **fully pass** this partial
        // convergence — the projection cannot read `loext:marker-style-name`,
        // so there is nothing for them to check.
        let before = projection_of_source(&content, &minimal_styles(), &control()).unwrap();
        let after = projection_of_rewritten(&partial, &minimal_styles(), &control()).unwrap();
        assert_eq!(
            before.stats.unresolved_style_refs, after.stats.unresolved_style_refs,
            "Q-1 passes"
        );
        let values = |nodes: &[crate::projection::ProjectionNode]| -> Vec<Vec<(String, String)>> {
            nodes
                .iter()
                .map(|node| {
                    node.computed_properties
                        .iter()
                        .map(|property| (property.property_key.clone(), property.value.clone()))
                        .collect()
                })
                .collect()
        };
        assert_eq!(values(&before.nodes), values(&after.nodes), "Q-2 passes");

        // So the protection has to come from the precondition, and it does
        // block this.
        assert_eq!(
            measure_repair_metric(
                &converge_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap_err()
            .diagnostic()
            .code,
            "REPAIR_REFERENCE_OUTSIDE_PROJECTION",
            "clause 7 is the only protection in this scope; it must not be removed on the grounds that Q-2 already gates this"
        );
    }

    // ---- The family fence widens to paragraph | text ----

    #[test]
    fn text_family_orphans_are_deleted_while_referenced_styles_are_kept() {
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                text_style("T1"),
                text_style("TORPHAN")
            ),
            r#"<text:p text:style-name="P1"><text:span text:style-name="T1">x</text:span></text:p>"#,
        );
        // From the paragraph family's perspective: P1 is referenced, nothing
        // is deletable — this proves the family fence actually narrows the
        // candidate set.
        assert_eq!(
            measure_repair_metric(
                &delete_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap(),
            0
        );
        // From the text family's perspective: TORPHAN is deletable.
        assert_eq!(
            measure_repair_metric(
                &delete_text_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap(),
            1
        );
        let execution = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &delete_text_op(),
            &control(),
        )
        .unwrap();
        assert_eq!((execution.metric.before, execution.metric.after), (1, 0));
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(out.contains(r#"style:name="T1""#));
        assert!(
            out.contains(r#"style:name="P1""#),
            "the other family must not be affected"
        );
        assert!(!out.contains("TORPHAN"));
        verify_repair_postconditions(
            &delete_text_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .unwrap();
    }

    #[test]
    fn metric_name_is_family_neutral() {
        assert_eq!(delete_op().metric_name(), "unreferencedAutomaticStyles");
        assert_eq!(
            delete_text_op().metric_name(),
            "unreferencedAutomaticStyles"
        );
        // v3: widening the ledger's domain expands the acceptance surface.
        // v4: keying the family test off direct children of `office:body`
        // narrows the acceptance surface.
        // v5: completing the classification table symmetrically across
        // parts lets the projection gate admit more documents, expanding
        // the acceptance surface.
        // v6: extending the classification table to 172 rows expands the
        // acceptance surface again.
        // v7: relaxing the header classification (deflate level hint)
        // expands the acceptance surface.
        // v8: routing version detection through odfvalidator's rules
        // expands the acceptance surface.
        // v9: accepting the table-cell family expands the acceptance
        // surface.
        // v10: accepting table-row expands it again.
        // v11: shape text-style inheritance changes the reference gate.
        // v12: accepting presentation bodies expands the source-family fence.
        // v13: row and column cell defaults join the table-cell reference set.
        // v14: presentation empty style references are treated as absent.
        // v15: accepting table-column expands the acceptance surface.
        // v16: accepting table expands it, and a table's own table:name no
        // longer counts as a reference in any family.
        assert_eq!(delete_op().version(), 16);
    }

    #[test]
    fn text_family_postcondition_blocks_wrongful_deletion_of_referenced_style() {
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                text_style("T1"),
                text_style("T2")
            ),
            r#"<text:p text:style-name="P1"><text:span text:style-name="T1">x</text:span><text:span text:style-name="T2">y</text:span></text:p>"#,
        );
        // Fabricated: deletes T2, which is still referenced by a text:span.
        let sabotaged = odt_content(
            &format!("{}{}", para_style("P1"), text_style("T1")),
            r#"<text:p text:style-name="P1"><text:span text:style-name="T1">x</text:span><text:span text:style-name="T2">y</text:span></text:p>"#,
        );
        let execution = RepairExecution {
            rewritten: vec![("content.xml".to_owned(), sabotaged)],
            declared_parts: vec!["content.xml".to_owned()],
            metric: RepairMetric {
                name: "unreferencedAutomaticStyles".to_owned(),
                direction: MetricDirection::Decreasing,
                before: 1,
                after: 0,
            },
            renamed: Vec::new(),
        };
        let error = verify_repair_postconditions(
            &delete_text_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .unwrap_err();
        assert!(
            matches!(
                error.diagnostic().code.as_str(),
                "REPAIR_POSTCONDITION_DANGLING_REFERENCE"
                    | "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"
                    | "REPAIR_POSTCONDITION_DELETION_SET_MISMATCH"
            ),
            "actual code: {}",
            error.diagnostic().code
        );
    }

    #[test]
    fn text_family_postcondition_blocks_tampering_with_kept_style() {
        let content = odt_content(
            &format!("{}{}", text_style("T1"), text_style("TORPHAN")),
            r#"<text:p text:style-name="P1"><text:span text:style-name="T1">x</text:span></text:p>"#,
        );
        // Fabricated: deletes the orphan **and** tampers with an attribute
        // of the style that should be kept — P-3 must catch this.
        let sabotaged = odt_content(
            r#"<style:style style:name="T1" style:family="text"><style:text-properties fo:font-weight="normal"/></style:style>"#,
            r#"<text:p text:style-name="P1"><text:span text:style-name="T1">x</text:span></text:p>"#,
        );
        let execution = RepairExecution {
            rewritten: vec![("content.xml".to_owned(), sabotaged)],
            declared_parts: vec!["content.xml".to_owned()],
            metric: RepairMetric {
                name: "unreferencedAutomaticStyles".to_owned(),
                direction: MetricDirection::Decreasing,
                before: 1,
                after: 0,
            },
            renamed: Vec::new(),
        };
        let error = verify_repair_postconditions(
            &delete_text_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .unwrap_err();
        assert!(
            matches!(
                error.diagnostic().code.as_str(),
                "REPAIR_POSTCONDITION_STYLE_MODIFIED"
                    | "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"
            ),
            "actual code: {}",
            error.diagnostic().code
        );
    }

    #[test]
    fn conservative_scan_covers_list_valued_reference_attributes_via_token_match() {
        // The full value of `text:class-names="A P2"` is not equal to `P2`;
        // tokenizing it must still count as a reference.
        let content = odt_content(
            &format!("{}{}", para_style("P1"), para_style("P2")),
            r#"<text:p text:style-name="P1" text:class-names="A P2">x</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(
                &delete_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap(),
            0,
            "P2 is referenced via class-names and must not be judged unreferenced"
        );
    }

    #[test]
    fn unreferenced_styles_deleted_while_referenced_styles_are_kept() {
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                para_style("ORPHAN1"),
                para_style("ORPHAN2")
            ),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(
                &delete_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap(),
            2
        );
        let execution = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &delete_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(execution.metric.before, 2);
        assert_eq!(execution.metric.after, 0);
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(out.contains(r#"style:name="P1""#));
        assert!(!out.contains("ORPHAN1") && !out.contains("ORPHAN2"));
        // All three postconditions pass
        verify_repair_postconditions(
            &delete_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .unwrap();
    }

    #[test]
    fn postcondition_blocks_wrongful_deletion_of_referenced_style() {
        // Manually fabricate an execution result that deletes something
        // still referenced; the postcondition must catch it.
        let content = odt_content(
            &format!("{}{}", para_style("P1"), para_style("P2")),
            r#"<text:p text:style-name="P1">x</text:p><text:p text:style-name="P2">y</text:p>"#,
        );
        let sabotaged = odt_content(
            &para_style("P1"),
            r#"<text:p text:style-name="P1">x</text:p><text:p text:style-name="P2">y</text:p>"#,
        );
        let execution = RepairExecution {
            rewritten: vec![("content.xml".to_owned(), sabotaged)],
            declared_parts: vec!["content.xml".to_owned()],
            metric: RepairMetric {
                name: "unreferencedParagraphAutomaticStyles".to_owned(),
                direction: MetricDirection::Decreasing,
                before: 1,
                after: 0,
            },
            renamed: Vec::new(),
        };
        let error = verify_repair_postconditions(
            &delete_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .unwrap_err();
        assert!(
            matches!(
                error.diagnostic().code.as_str(),
                "REPAIR_POSTCONDITION_DANGLING_REFERENCE"
                    | "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"
                    | "REPAIR_POSTCONDITION_DELETION_SET_MISMATCH"
            ),
            "actual code: {}",
            error.diagnostic().code
        );
    }

    #[test]
    fn postcondition_blocks_tampering_with_kept_style() {
        let content = odt_content(
            &format!("{}{}", para_style("P1"), para_style("ORPHAN")),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        // Deletes the orphan, but also tampers with P1's attribute along
        // the way
        let tampered = odt_content(
            r#"<style:style style:name="P1" style:family="paragraph"><style:paragraph-properties fo:margin-top="9cm"/></style:style>"#,
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        let execution = RepairExecution {
            rewritten: vec![("content.xml".to_owned(), tampered)],
            declared_parts: vec!["content.xml".to_owned()],
            metric: RepairMetric {
                name: "unreferencedParagraphAutomaticStyles".to_owned(),
                direction: MetricDirection::Decreasing,
                before: 1,
                after: 0,
            },
            renamed: Vec::new(),
        };
        let error = verify_repair_postconditions(
            &delete_op(),
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        )
        .unwrap_err();
        assert!(
            matches!(
                error.diagnostic().code.as_str(),
                "REPAIR_POSTCONDITION_STYLE_MODIFIED"
                    | "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"
            ),
            "actual code: {}",
            error.diagnostic().code
        );
    }

    #[test]
    fn fail_closed_conditions_each_hold_independently() {
        let styles = minimal_styles();
        // style:map (a conditional style)
        let with_map = odt_content(
            &format!(
                r#"{}<style:style style:name="C1" style:family="paragraph"><style:map style:condition="x" style:apply-style-name="P1"/></style:style>"#,
                para_style("P1")
            ),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        assert_eq!(
            execute_repair_operation(
                &with_map,
                &styles,
                &crate::package_update::ExtraParts::default(),
                &delete_op(),
                &control()
            )
            .unwrap_err()
            .diagnostic()
            .code,
            "REPAIR_CONDITIONAL_STYLE_UNSUPPORTED"
        );

        // an automatic-to-automatic parent chain
        let chained = odt_content(
            &format!(
                r#"{}<style:style style:name="P2" style:family="paragraph" style:parent-style-name="P1"/>"#,
                para_style("P1")
            ),
            r#"<text:p text:style-name="P2">x</text:p>"#,
        );
        assert_eq!(
            execute_repair_operation(
                &chained,
                &styles,
                &crate::package_update::ExtraParts::default(),
                &delete_op(),
                &control()
            )
            .unwrap_err()
            .diagnostic()
            .code,
            "REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED"
        );

        // not a text family
        let spreadsheet = format!(
            r#"<?xml version="1.0"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}"><office:body><office:spreadsheet/></office:body></office:document-content>"#
        );
        assert_eq!(
            execute_repair_operation(
                spreadsheet.as_bytes(),
                &styles,
                &crate::package_update::ExtraParts::default(),
                &delete_op(),
                &control()
            )
            .unwrap_err()
            .diagnostic()
            .code,
            "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED"
        );

        // missing style:name
        let nameless = odt_content(
            r#"<style:style style:family="paragraph"/>"#,
            r#"<text:p>x</text:p>"#,
        );
        assert_eq!(
            execute_repair_operation(
                &nameless,
                &styles,
                &crate::package_update::ExtraParts::default(),
                &delete_op(),
                &control()
            )
            .unwrap_err()
            .diagnostic()
            .code,
            "REPAIR_STYLE_NAME_MISSING"
        );
    }

    #[test]
    fn parent_pointing_to_common_style_does_not_trigger_fail_closed() {
        // Measured on a real fixture: 6 automatic styles, 5 of which have a
        // parent, all pointing at a common style. An implementation that
        // rejects whenever there is a parent would reject almost every real
        // document.
        let content = odt_content(
            r#"<style:style style:name="P1" style:family="paragraph" style:parent-style-name="Standard"/>"#,
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(
                &delete_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap(),
            0
        );
    }

    /// `remap_projection_failure()` passes control/resource-class core codes
    /// through unchanged.
    ///
    /// A remapped code starts with `REPAIR_`, and the protocol layer's
    /// catch-all arm turns that into `REPAIR_PRECONDITION_UNSUPPORTED`
    /// (`operation`/exit 5) — which is wrong for cancellation, timeouts, and
    /// resource limits. This test pins down which codes must **not** be
    /// wrapped.
    #[test]
    fn control_and_resource_projection_failures_pass_through_unwrapped() {
        for code in [
            "CANCELLED",
            "DEADLINE_EXCEEDED",
            "XML_LIMIT_DEPTH",
            "XML_LIMIT_ATTRIBUTES",
            "XML_LIMIT_NAME_BYTES",
        ] {
            let error = remap_projection_failure(
                Err(PackageError::code(code)),
                "REPAIR_POSTCONDITION_PROJECTION_FAILED",
            )
            .expect_err("must remain an Err");
            assert_eq!(
                error.diagnostic().code.as_str(),
                code,
                "{code}'s real code is RESOURCE_*; it must not be rewritten to REPAIR_*"
            );
        }
    }

    /// The other half of the same function: XML **format** errors and
    /// projection codes must still be remapped.
    ///
    /// The dividing line is **correctness** — the format group's current
    /// public codes and messages are correct, and there is no license to
    /// change what isn't wrong. This test makes "only pass through what
    /// should pass through" checkable.
    #[test]
    fn xml_format_group_and_projection_codes_still_remapped() {
        for code in [
            "XML_MALFORMED",
            "XML_UNBOUND_PREFIX",
            "XML_TREE_PARSE_FAILED",
            "PROJECTION_ADDRESS_UNREPRESENTABLE",
        ] {
            let error = remap_projection_failure(
                Err(PackageError::code(code)),
                "REPAIR_POSTCONDITION_PROJECTION_FAILED",
            )
            .expect_err("must remain an Err");
            assert_eq!(
                error.diagnostic().code.as_str(),
                "REPAIR_POSTCONDITION_PROJECTION_FAILED"
            );
            assert_eq!(
                error.diagnostic().detail.as_deref(),
                Some(code),
                "the original code must be threaded through detail into the nested message table"
            );
        }
    }

    /// `T2`: once the postcondition's **dedicated budget** is exceeded, the
    /// error surfaces **unchanged** as `DEADLINE_EXCEEDED`, not as some
    /// `REPAIR_POSTCONDITION_*` code.
    ///
    /// This test exercises the real path (`verify_repair_postconditions` →
    /// `projections_of` → `preflight_xml`'s per-iteration `control.check()`),
    /// not a direct call.
    #[test]
    fn postcondition_timeout_surfaces_as_deadline_unchanged() {
        let (content, styles) = fixture_parts("STYLES-ODT-AUTOMATIC.odt");
        let expired = ExecutionControl::new(std::time::Duration::ZERO);
        let execution = RepairExecution {
            declared_parts: vec!["content.xml".to_owned()],
            rewritten: vec![("content.xml".to_owned(), content.clone())],
            metric: RepairMetric {
                name: "nonCanonicalDuplicateStyleReferences".to_owned(),
                direction: MetricDirection::Decreasing,
                before: 0,
                after: 0,
            },
            renamed: Vec::new(),
        };
        let error = verify_repair_postconditions(
            &RepairOperation::ConvergeDuplicateAutomaticStyles {
                style_family: StyleFamily::Paragraph,
            },
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &execution,
            &expired,
        )
        .expect_err("a zero budget must always time out");
        assert_eq!(error.diagnostic().code.as_str(), "DEADLINE_EXCEEDED");
    }

    // ---- Canonicalized serialization is injective and covers every child node ----

    /// A paragraph automatic style with adjustable inner content and extra
    /// attributes.
    fn paragraph_style_with_attrs_and_inner(
        name: &str,
        extra_attributes: &str,
        inner: &str,
    ) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="paragraph"{extra_attributes}>{inner}</style:style>"#
        )
    }

    const MARGIN_TOP_ZERO_PROPS: &str = r#"<style:paragraph-properties fo:margin-top="0cm"/>"#;

    fn duplicate_group_count(styles: &str) -> usize {
        let content = odt_content(
            styles,
            r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#,
        );
        let (xot, document) = parse(&content, &control()).expect("fixture must parse");
        duplicate_groups(&xot, document, StyleFamily::Paragraph).len()
    }

    /// Each case carries its own **positive control**: once the difference
    /// is removed, the two must end up in the same group. Without this,
    /// "not grouped" and "grouping is entirely broken" would be
    /// indistinguishable from the assertions alone (an anti-trivial-pass
    /// guard).
    fn assert_difference_prevents_grouping(
        label: &str,
        a_extra: &str,
        a_inner: &str,
        b_extra: &str,
        b_inner: &str,
    ) {
        let differing = format!(
            "{}{}",
            paragraph_style_with_attrs_and_inner("A", a_extra, a_inner),
            paragraph_style_with_attrs_and_inner("B", b_extra, b_inner)
        );
        assert_eq!(
            duplicate_group_count(&differing),
            0,
            "{label}: a differing pair must not group"
        );
        let identical = format!(
            "{}{}",
            paragraph_style_with_attrs_and_inner("A", a_extra, a_inner),
            paragraph_style_with_attrs_and_inner("B", a_extra, a_inner)
        );
        assert_eq!(
            duplicate_group_count(&identical),
            1,
            "{label} positive control: once the difference is removed, they must group"
        );
    }

    /// T1: differs only by an embedded comment.
    #[test]
    fn t1_comment_prevents_grouping() {
        assert_difference_prevents_grouping(
            "T1 comment",
            "",
            &format!("<!--x-->{MARGIN_TOP_ZERO_PROPS}"),
            "",
            MARGIN_TOP_ZERO_PROPS,
        );
    }

    /// T2: differs only by embedded non-whitespace text.
    #[test]
    fn t2_text_prevents_grouping() {
        assert_difference_prevents_grouping(
            "T2 non-whitespace text",
            "",
            &format!("x{MARGIN_TOP_ZERO_PROPS}"),
            "",
            MARGIN_TOP_ZERO_PROPS,
        );
    }

    /// T2b: differs only by embedded whitespace text (the pretty-printed case).
    #[test]
    fn t2b_whitespace_text_prevents_grouping() {
        assert_difference_prevents_grouping(
            "T2b whitespace text",
            "",
            &format!("\n  {MARGIN_TOP_ZERO_PROPS}"),
            "",
            MARGIN_TOP_ZERO_PROPS,
        );
    }

    /// T3: differs only by a processing instruction.
    #[test]
    fn t3_processing_instruction_prevents_grouping() {
        assert_difference_prevents_grouping(
            "T3 PI",
            "",
            &format!("<?keep d?>{MARGIN_TOP_ZERO_PROPS}"),
            "",
            MARGIN_TOP_ZERO_PROPS,
        );
    }

    /// T3b: differs only by **child node order**. An earlier encoding
    /// skipped non-element children, so both sides hashed the same.
    #[test]
    fn t3b_child_node_order_prevents_grouping() {
        assert_difference_prevents_grouping(
            "T3b child node order",
            "",
            &format!("<!--a-->{MARGIN_TOP_ZERO_PROPS}"),
            "",
            &format!("{MARGIN_TOP_ZERO_PROPS}<!--a-->"),
        );
    }

    /// T4: differs only by a **local `xmlns` declaration**. An earlier
    /// encoding only read `attributes()`, while xot puts declarations on a
    /// separate `namespaces()` facet.
    #[test]
    fn t4_local_namespace_declaration_prevents_grouping() {
        assert_difference_prevents_grouping(
            "T4 local xmlns",
            r#" xmlns:zz="urn:zz""#,
            MARGIN_TOP_ZERO_PROPS,
            "",
            MARGIN_TOP_ZERO_PROPS,
        );
    }

    /// T6b: the type tag. A text node and a comment node with **identical
    /// content** must not hash the same -- the length-prefix encoding gives
    /// both the same payload shape (`<len>:<content>`), so **only the type
    /// tag distinguishes them** (this is the exact pair that would break if
    /// the type tag were removed).
    #[test]
    fn t6b_type_tag_distinguishes_text_from_comment() {
        assert_difference_prevents_grouping(
            "T6b type tag",
            "",
            &format!("keep{MARGIN_TOP_ZERO_PROPS}"),
            "",
            &format!("<!--keep-->{MARGIN_TOP_ZERO_PROPS}"),
        );
    }

    /// T5 (**acceptance**): two fully identical definitions must still
    /// group.
    ///
    /// This case alone is **not sufficient** to validate the fingerprint -- it
    /// would still pass even under a broken fingerprint that always returns
    /// the same constant. Its purpose is to guard against a tightened check
    /// breaking genuine duplicates apart.
    #[test]
    fn t5_identical_nodes_still_group() {
        let styles = format!(
            "{}{}",
            paragraph_style_with_attrs_and_inner("A", "", MARGIN_TOP_ZERO_PROPS),
            paragraph_style_with_attrs_and_inner("B", "", MARGIN_TOP_ZERO_PROPS)
        );
        assert_eq!(duplicate_group_count(&styles), 1);
    }

    /// T6: a fixed fixture. Two `style:style` elements have different
    /// expanded attributes (`{urn:n}a="foo:b=bar"` vs
    /// `{urn:n:a=foo}b="bar"`), yet an earlier encoding produced **exactly
    /// the same** hash for both (confirmed by running it against xot). This
    /// is legal XML -- no illegal characters needed.
    #[test]
    fn t6_legitimate_collision_no_longer_causes_grouping() {
        let doc = |second: &str| {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:x="urn:n" xmlns:y="urn:n:a=foo"><office:automatic-styles><style:style style:name="A" style:family="paragraph" x:a="foo:b=bar"/>{second}</office:automatic-styles><office:body><office:text><text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p></office:text></office:body></office:document-content>"#
            )
            .into_bytes()
        };
        let count = |bytes: &[u8]| {
            let (xot, document) = parse(bytes, &control()).expect("fixture must parse");
            duplicate_groups(&xot, document, StyleFamily::Paragraph).len()
        };
        assert_eq!(
            count(&doc(
                r#"<style:style style:name="B" style:family="paragraph" y:b="bar"/>"#
            )),
            0,
            "a colliding pair must not group -- their expanded attributes differ"
        );
        // Positive control: when they are genuinely identical, they must group.
        assert_eq!(
            count(&doc(
                r#"<style:style style:name="B" style:family="paragraph" x:a="foo:b=bar"/>"#
            )),
            1,
            "positive control: identical expanded attributes must group"
        );
    }

    /// T7: a permanent **regression sentinel for xot upgrades**.
    ///
    /// This is not evidence that the surrounding logic is correct (four
    /// examples cannot support a universal claim) -- it exists to pin down
    /// the external dependency that xot will not start rewriting local
    /// `xmlns` declarations after a version upgrade.
    #[test]
    fn t7_xot_preserves_local_namespace_declaration() {
        let cases = [
            r#"<r xmlns:a="urn:a"><c xmlns:b="urn:b" b:x="1"/></r>"#,
            r#"<r xmlns:a="urn:a"><c xmlns:b="urn:b"/></r>"#, // declared but unused
            r#"<r xmlns:a="urn:a"><c xmlns:a="urn:a2" a:x="1"/></r>"#, // same prefix, shadowed
            r#"<r xmlns="urn:d"><c xmlns="urn:e"/></r>"#,     // default namespace switch
        ];
        for case in cases {
            let mut xot = Xot::new();
            let document = xot.parse(case).expect("case must parse");
            let rendered = xot.to_string(document).expect("must be serializable");
            assert_eq!(
                rendered, case,
                "round-trip must be byte-for-byte identical: {case}"
            );
            let mut again = Xot::new();
            let reparsed = again.parse(&rendered).expect("must be re-parseable");
            let view = |x: &Xot, root: Node| -> Vec<Vec<(String, String)>> {
                x.descendants(root)
                    .filter(|node| x.element(*node).is_some())
                    .map(|node| {
                        namespace_view(x, node)
                            .into_iter()
                            .map(|(prefix, uri)| (prefix.to_owned(), uri.to_owned()))
                            .collect()
                    })
                    .collect()
            };
            assert_eq!(
                view(&xot, document),
                view(&again, reparsed),
                "namespace declarations must match node-for-node: {case}"
            );
        }
    }

    /// The injectivity claim for canonical encoding is scoped to **the
    /// tree's child nodes** -- `children()` never yields attribute or
    /// namespace nodes. `encode_node()`'s `'A'`/`'N'` branches rely on this
    /// directly.
    #[test]
    fn child_node_is_never_an_attribute_or_namespace_node() {
        let content = odt_content(
            &format!("{}{}", para_style("P1"), text_style("T1")),
            r#"<text:p text:style-name="P1"><text:span text:style-name="T1">a</text:span></text:p>"#,
        );
        let (xot, document) = parse(&content, &control()).expect("fixture must parse");
        for node in xot.descendants(document) {
            for child in xot.children(node) {
                assert!(
                    !matches!(xot.value(child), Value::Attribute(_) | Value::Namespace(_)),
                    "the injectivity claim is scoped to the tree's child nodes"
                );
            }
        }
    }

    // ---- Soundness checks for the selection used on an actual change ----

    /// A selector used for injection: picks only the automatic styles with
    /// the given names.
    ///
    /// The injected selection result is **shared** -- both `P-3`'s expected
    /// set and `P-4`'s rebuild use it, so those two checks pass **by
    /// construction** and only `P-5` can catch a problem here. Corrupting
    /// only the executor's output, without touching the selection itself,
    /// would not exercise this check.
    fn select_named_automatic_styles(
        names: &'static [&'static str],
    ) -> impl Fn(&Xot, Node, StyleFamily) -> Vec<Node> {
        move |xot, document, family| {
            automatic_styles_of(xot, document, family)
                .into_iter()
                .filter(|(name, _)| names.contains(&name.as_str()))
                .map(|(_, node)| node)
                .collect()
        }
    }

    /// `TARGET` (paragraph) is referenced only by `body_reference`; `P1` is
    /// referenced by a `text:p`.
    fn delete_target_reference_content(
        extra_styles: &str,
        body_reference: &str,
        with_target: bool,
    ) -> Vec<u8> {
        let target = if with_target {
            r#"<style:style style:name="TARGET" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>"#
        } else {
            ""
        };
        odt_content(
            &format!("{}{target}{extra_styles}", para_style("P1")),
            &format!(r#"<text:p text:style-name="P1">a</text:p>{body_reference}"#),
        )
    }

    fn delete_postcondition_error_for_reference(
        extra_styles: &str,
        body_reference: &str,
    ) -> PackageError {
        let input = delete_target_reference_content(extra_styles, body_reference, true);
        let output = delete_target_reference_content(extra_styles, body_reference, false);
        verify_delete_postconditions_with_selection(
            &input,
            &minimal_styles(),
            &output,
            StyleFamily::Paragraph,
            &control(),
            select_named_automatic_styles(&["TARGET"]),
        )
        .expect_err("P-5 must catch this: the deleted style is still referenced in the output at a schema-classified location")
    }

    /// T1: `text:a@text:style-name` (a reference the projection knows about
    /// but does not resolve).
    ///
    /// This is a reachable counter-example: this reference is not counted
    /// in `unresolved_style_refs` and produces no `ProjectionNode`, so
    /// `P-1`/`P-2` are blind to it; `P-3`/`P-4` share the same source as the
    /// injected selection. **Only `P-5` catches it.**
    #[test]
    fn t1_p5_blocks_wrongful_deletion_of_style_referenced_by_text_a() {
        let error = delete_postcondition_error_for_reference(
            "",
            r#"<text:p><text:a text:style-name="TARGET">x</text:a></text:p>"#,
        );
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_DANGLING_REFERENCE"
        );
        let detail = error
            .diagnostic()
            .detail
            .clone()
            .expect("detail must carry a concrete locator");
        assert!(detail.starts_with("TARGET@"), "detail={detail}");
        assert!(
            detail.contains(":a@"),
            "detail must name the carrier element: {detail}"
        );
    }

    /// `T2`: `text:class-names` (`KnownUnread`, **list-typed** -- exercises
    /// whitespace splitting).
    #[test]
    fn t2_p5_blocks_wrongful_deletion_of_style_referenced_by_class_names() {
        let error = delete_postcondition_error_for_reference(
            "",
            r#"<text:p text:style-name="P1" text:class-names="P1 TARGET">x</text:p>"#,
        );
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_DANGLING_REFERENCE"
        );
        assert!(
            error
                .diagnostic()
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("class-names")),
            "detail must name class-names"
        );
    }

    /// `C2` (**a division-of-labor comparison, not credit for this test**):
    /// `style:parent-style-name` (a `Chain` reference).
    ///
    /// This was originally recorded as `T3` (claiming "only `P-5` catches
    /// this"), but a mutation test proved that claim vacuous: deleting the
    /// parent-chain target increases the projection's
    /// `unresolved_style_refs`, so **`P-1` catches it first**, using the
    /// **same code** (`REPAIR_POSTCONDITION_DANGLING_REFERENCE`). Under a
    /// mutant where `P-5` only scans `NodeRef` carriers, the original test
    /// **still passed** — it never actually exercised `P-5`.
    ///
    /// The two are told apart by `detail`: `P-1` carries **no** detail,
    /// `P-5` carries `<name>@<element>@<attribute>`. This test pins down
    /// the fact that it is `P-1` that catches it first.
    ///
    /// **`P-5`'s coverage of `Chain`-class carriers therefore has no
    /// isolated behavioral test** — it is pinned only structurally, by the
    /// test that checks the reference-carrier set is exactly the three
    /// content-side classes.
    #[test]
    fn c2_parent_chain_reference_blocked_by_p1_first() {
        let error = delete_postcondition_error_for_reference(
            r#"<style:style style:name="CHILD" style:family="paragraph" style:parent-style-name="TARGET"><style:paragraph-properties fo:margin-top="2cm"/></style:style>"#,
            r#"<text:p text:style-name="CHILD">x</text:p>"#,
        );
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_DANGLING_REFERENCE"
        );
        assert!(
            error.diagnostic().detail.is_none(),
            "no detail => this was raised by P-1; if P-5 ever starts catching this first, this test will fail and flag the need to update this comment"
        );
    }

    /// `T6` (**acceptance**): a same-named value on a `NotAReference` triple
    /// must **not** trigger `P-5`.
    ///
    /// Exercised twice. With an injected selection, `P-5` is the only check
    /// that could object. Without injection, the real selector reaches the
    /// same state: `referenced_tokens()` skips `table:table@table:name`, so
    /// `TARGET` is selected and deleted, and `P-5` then scans an output whose
    /// table still carries `table:name="TARGET"`.
    #[test]
    fn t6_not_a_reference_address_does_not_trigger_p5() {
        let table = r#"<table:table xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" table:name="TARGET"/>"#;
        let input = delete_target_reference_content("", table, true);
        let output = delete_target_reference_content("", table, false);
        verify_delete_postconditions_with_selection(
            &input,
            &minimal_styles(),
            &output,
            StyleFamily::Paragraph,
            &control(),
            select_named_automatic_styles(&["TARGET"]),
        )
        .expect("table:name is NotAReference; P-5 must not trigger");

        let extra = crate::package_update::ExtraParts::default();
        let execution =
            execute_repair_operation(&input, &minimal_styles(), &extra, &delete_op(), &control())
                .unwrap();
        assert_eq!(
            (execution.metric.before, execution.metric.after),
            (1, 0),
            "the real selector picks TARGET"
        );
        verify_repair_postconditions(
            &delete_op(),
            &input,
            &minimal_styles(),
            &extra,
            &execution,
            &control(),
        )
        .expect("table:name is NotAReference; P-5 must not trigger on the real selection");
        let rewritten = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(!rewritten.contains(r#"style:name="TARGET""#));
        assert!(rewritten.contains(r#"table:name="TARGET""#));
    }

    /// `T8` (**acceptance**): the same name reused across families.
    ///
    /// Pins down that `referenced_tokens()` is **family-blind** — so when
    /// text's `SHARED` is referenced, paragraph's `SHARED` is **not deleted
    /// at all**. This is a shape that was previously fixed as a bug.
    #[test]
    fn t8_cross_family_same_name_does_not_trigger_p5() {
        let content = odt_content(
            &format!(
                r#"{}<style:style style:name="SHARED" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>{}"#,
                para_style("P1"),
                text_style("SHARED")
            ),
            r#"<text:p text:style-name="P1"><text:span text:style-name="SHARED">a</text:span></text:p>"#,
        );
        let (xot, document) = parse(&content, &control()).expect("fixture must parse");
        let doomed = unreferenced_automatic_styles(&xot, document, StyleFamily::Paragraph);
        assert!(
            doomed.is_empty(),
            "the family-blind scan must also keep paragraph's SHARED"
        );
        // So the metric is 0 — there is nothing to delete, and P-5 has
        // nothing to trigger on.
        assert_eq!(
            measure_repair_metric(
                &delete_op(),
                &content,
                &minimal_styles(),
                &crate::package_update::ExtraParts::default(),
                &control()
            )
            .unwrap(),
            0
        );
    }

    /// `T9`: pins down the precondition for the union-coverage theorem.
    ///
    /// If the name being deleted appears on an **unclassified** triple, the
    /// projection layer rejects it outright, so `P-5` is **unreachable**.
    /// If `projections_of()` is ever moved to run after `P-5`, this test
    /// will fail.
    ///
    /// **The carrier is a synthetic attribute in a foreign namespace.**
    /// This test originally used `draw:rect@draw:style-name`, but once that
    /// triple was added to the classification table, the projection
    /// started passing and `P-5` triggered instead
    /// (`REPAIR_POSTCONDITION_DANGLING_REFERENCE`) — this test's premise
    /// had quietly died. By definition, the classification table will
    /// eventually grow to cover any real triple whose value could
    /// plausibly be a style name, so no real triple can serve as
    /// "permanently unclassified" indefinitely; the same workaround is
    /// used by the `PROJECTION-UNCLASSIFIED-REF.odt` projection
    /// fixture.
    #[test]
    fn t9_unclassified_carrier_rejected_at_projection_layer() {
        // An attribute in a foreign namespace is not part of any ODF spec,
        // so it will never get added to the classification table.
        let unclassified = r#"<draw:rect xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:probe="urn:x-odf-rs:test:unclassified:1.0" probe:style-ref="TARGET"/>"#;
        let input = delete_target_reference_content("", unclassified, true);
        let output = delete_target_reference_content("", unclassified, false);
        // **Witness that this is unclassified**: this test's entire
        // persuasive force rests on the fact that this triple really is
        // absent from the classification table. Without this assertion,
        // any future addition to that table would silently degrade this
        // test from "proves the gate blocks this" to "proves the gate lets
        // it through" — and the two are indistinguishable by the test's
        // name alone. This has actually happened once before (the original
        // witness, `draw:rect@draw:style-name`, got classified, and this
        // test started reading `REPAIR_POSTCONDITION_DANGLING_REFERENCE`).
        assert!(
            crate::projection::classify_reference(
                "content.xml",
                ("urn:oasis:names:tc:opendocument:xmlns:drawing:1.0", "rect"),
                ("urn:x-odf-rs:test:unclassified:1.0", "style-ref"),
            )
            .is_none(),
            "this test assumes this triple is unclassified; if it is ever classified, switch to a different unclassified triple"
        );
        let error = verify_delete_postconditions_with_selection(
            &input,
            &minimal_styles(),
            &output,
            StyleFamily::Paragraph,
            &control(),
            select_named_automatic_styles(&["TARGET"]),
        )
        .expect_err("an unclassified carrier must be rejected outright at the projection layer");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_PROJECTION_FAILED",
            "must stop at the projection layer, not fall through to P-5"
        );
    }

    /// The carrier set `P-5` uses is **exactly** the three content-side
    /// classes, and rows classified `NotAReference` are explicitly
    /// excluded.
    ///
    /// When the classification table changes in the future, this test
    /// keeps the implementation from **silently drifting apart** from the
    /// union-coverage theorem.
    #[test]
    fn reference_carrier_set_is_exactly_the_reference_content_side_kinds() {
        use crate::projection::{RefClass, STYLE_REFERENCE_SOURCES};
        let carriers = crate::projection::content_reference_carriers();
        let mut expected = 0usize;
        for source in STYLE_REFERENCE_SOURCES {
            let key = (
                source.element.0,
                source.element.1,
                source.attribute.0,
                source.attribute.1,
            );
            let content_side = source.part == "content.xml";
            match source.class {
                RefClass::NodeRef
                | RefClass::InheritedCell
                | RefClass::Chain
                | RefClass::KnownUnread
                    if content_side =>
                {
                    assert!(
                        carriers.contains(&key),
                        "all reference content-side classes must be present: {key:?}"
                    );
                    expected += 1;
                }
                RefClass::NotAReference => {
                    assert!(
                        !carriers.contains(&key),
                        "NotAReference must not be included: {key:?}"
                    );
                }
                _ => {}
            }
        }
        assert_eq!(
            carriers.len(),
            expected,
            "must not include any triple outside the table"
        );
        assert!(expected > 0, "anti-trivial: the set must not be empty");
    }

    /// A converge selector used for injection: returns a hand-built group.
    fn select_hand_built_duplicate_group(
        canonical: &'static str,
        non_canonical: &'static [&'static str],
    ) -> impl Fn(&Xot, Node, StyleFamily) -> Vec<DuplicateGroup> {
        move |_xot, _document, _family| {
            let mut members: BTreeSet<String> =
                non_canonical.iter().map(|n| (*n).to_owned()).collect();
            members.insert(canonical.to_owned());
            vec![DuplicateGroup {
                canonical: canonical.to_owned(),
                non_canonical: non_canonical.iter().map(|n| (*n).to_owned()).collect(),
                members,
            }]
        }
    }

    /// `A` and `B` are each used by one `text:p`; when `converged` is true,
    /// B's user is repointed to A.
    fn converge_reference_content(
        a_definition: &str,
        b_definition: &str,
        converged: bool,
    ) -> Vec<u8> {
        let second = if converged { "A" } else { "B" };
        odt_content(
            &format!("{a_definition}{b_definition}"),
            &format!(
                r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="{second}">b</text:p>"#
            ),
        )
    }

    fn converge_postcondition_result(a_definition: &str, b_definition: &str) -> Result<()> {
        verify_converge_postconditions_with_selection(
            &converge_reference_content(a_definition, b_definition, false),
            &minimal_styles(),
            &converge_reference_content(a_definition, b_definition, true),
            StyleFamily::Paragraph,
            &control(),
            select_hand_built_duplicate_group("A", &["B"]),
        )
    }

    /// Builds a paragraph automatic style; `inner` is the content of the
    /// `style:style` element.
    fn paragraph_style_with_inner(name: &str, inner: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="paragraph">{inner}</style:style>"#
        )
    }

    /// `T4`: canonical is swapped for a style that differs only in a
    /// property the projection does not map.
    ///
    /// `Q-1`-`Q-6` all pass — `converge`'s semantic layer does **not**
    /// compare `skippedUnmappedProperties` (on a real-world corpus this
    /// value totals 3,204, and is nonzero in 9 out of 10 documents).
    #[test]
    fn t4_q7_blocks_difference_in_unmapped_attribute() {
        let props = |value: &str| {
            format!(
                r#"<style:paragraph-properties xmlns:zz="urn:zz" fo:margin-top="1cm" zz:custom="{value}"/>"#
            )
        };
        let error = converge_postcondition_result(
            &paragraph_style_with_inner("A", &props("one")),
            &paragraph_style_with_inner("B", &props("two")),
        )
        .expect_err("Q-7 must block this: the old and new definitions are not equivalent");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_NOT_EQUIVALENT"
        );
        assert_eq!(error.diagnostic().detail.as_deref(), Some("B->A"));
    }

    /// `T5`: differs only in an **embedded comment**.
    #[test]
    fn t5_q7_blocks_difference_in_comment() {
        let error = converge_postcondition_result(
            &paragraph_style_with_inner(
                "A",
                r#"<!--x--><style:paragraph-properties fo:margin-top="1cm"/>"#,
            ),
            &paragraph_style_with_inner(
                "B",
                r#"<style:paragraph-properties fo:margin-top="1cm"/>"#,
            ),
        )
        .expect_err("Q-7 must block this");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_NOT_EQUIVALENT"
        );
    }

    /// `T5c`: differs only in a **local `xmlns` declaration** (the
    /// projection does not read namespace declarations).
    #[test]
    fn t5c_q7_blocks_difference_in_namespace_declaration() {
        let error = converge_postcondition_result(
            r#"<style:style xmlns:zz="urn:zz" style:name="A" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>"#,
            &paragraph_style_with_inner("B", r#"<style:paragraph-properties fo:margin-top="1cm"/>"#),
        )
        .expect_err("Q-7 must block this");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_NOT_EQUIVALENT"
        );
    }

    /// `T10`: two definitions with the same family and name but **different
    /// content** both participate in the rewrite ⇒ `Q-7`'s **exactly-one
    /// arm**.
    ///
    /// The difference between the two definitions must be one **the
    /// projection cannot see** -- if it differed in a mapped attribute,
    /// `Q-2` would block it first and this arm would go untested.
    #[test]
    fn t10_exactly_one_arm_blocks_duplicate_definitions_with_same_name() {
        // The difference between the two `B`s must be **invisible to the
        // projection** (an embedded comment here), otherwise `Q-2` blocks it
        // first and the exactly-one arm goes untested.
        let duplicated = format!(
            "{}{}",
            paragraph_style_with_inner("B", r#"<style:paragraph-properties fo:margin-top="1cm"/>"#),
            paragraph_style_with_inner(
                "B",
                r#"<!--x--><style:paragraph-properties fo:margin-top="1cm"/>"#
            )
        );
        let error = converge_postcondition_result(
            &paragraph_style_with_inner(
                "A",
                r#"<style:paragraph-properties fo:margin-top="1cm"/>"#,
            ),
            &duplicated,
        )
        .expect_err("Q-7's exactly-one arm must block this");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_NOT_EQUIVALENT"
        );
        assert_eq!(
            error.diagnostic().detail.as_deref(),
            Some("B#ambiguous-definition")
        );
    }

    /// `C1` (shown for contrast in the division of labor, not a property
    /// this check adds): the difference is in an attribute **the projection
    /// does map** ⇒ **`Q-2` catches it first**, `Q-7` is never reached.
    ///
    /// Recorded so that `Q-7` is not misread as "replacing `Q-2`": it only
    /// covers the part the projection cannot see.
    #[test]
    fn c1_q2_blocks_difference_in_mapped_attribute_first() {
        let error = converge_postcondition_result(
            &paragraph_style_with_inner(
                "A",
                r#"<style:paragraph-properties fo:margin-top="1cm"/>"#,
            ),
            &paragraph_style_with_inner(
                "B",
                r#"<style:paragraph-properties fo:margin-top="9cm"/>"#,
            ),
        )
        .expect_err("Q-2 must block this first");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"
        );
    }

    /// **Acceptance**: a genuine duplicate group still passes all seven
    /// gates, `Q-7` included.
    #[test]
    fn genuine_duplicate_group_still_passes_q7() {
        let definition = r#"<style:paragraph-properties fo:margin-top="1cm"/>"#;
        converge_postcondition_result(
            &paragraph_style_with_inner("A", definition),
            &paragraph_style_with_inner("B", definition),
        )
        .expect("identical definitions must pass");
    }

    // ================= `delete_unused_converted_named_styles` =================

    /// A `styles.xml` whose `office:styles` holds three converter-fingerprint named styles.
    fn converted_styles(extra_attr: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:styles><style:style style:name="WW8Num1" style:family="paragraph"{extra_attr}/><style:style style:name="WW_TextBody" style:family="paragraph"/><text:list-style style:name="WW8Num2"/><style:style style:name="MyOwnStyle" style:family="paragraph"/></office:styles></office:document-styles>"#
        )
        .into_bytes()
    }

    fn body(inner: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:automatic-styles/><office:body><office:text>{inner}</office:text></office:body></office:document-content>"#
        )
        .into_bytes()
    }

    fn converted_op() -> RepairOperation {
        RepairOperation::DeleteUnusedConvertedNamedStyles
    }

    #[test]
    fn zero_reference_fingerprinted_named_style_deleted_while_users_own_style_untouched() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="MyOwnStyle">x</text:p>"#);
        let execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .unwrap();

        // The metric is the **candidate count** (i.e. sidebar entries):
        // all three fingerprinted styles have zero references, so all get
        // deleted, 3 -> 0.
        assert_eq!(execution.metric.before, 3);
        assert_eq!(execution.metric.after, 0);

        let rewritten = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(
            !rewritten.contains("WW8Num1"),
            "a fingerprinted style should have been deleted"
        );
        assert!(
            !rewritten.contains("WW_TextBody"),
            "a fingerprinted style should have been deleted"
        );
        assert!(
            !rewritten.contains("WW8Num2"),
            "text:list-style is also within the element scope"
        );
        assert!(
            rewritten.contains("MyOwnStyle"),
            "the user's own style is outside the fence; not a single character may change"
        );
    }

    #[test]
    fn declares_and_rewrites_only_styles_xml() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(
            converted_op().declared_parts(),
            vec!["styles.xml".to_owned()]
        );
        assert_eq!(execution.rewritten.len(), 1);
        assert_eq!(execution.rewritten[0].0, "styles.xml");
    }

    #[test]
    fn referenced_style_is_not_deleted() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);
        let execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(
            execution.metric.before, 3,
            "the candidate count is unaffected by whether something is referenced"
        );
        assert_eq!(execution.metric.after, 1, "the referenced one must survive");
        let rewritten = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(
            rewritten.contains("WW8Num1"),
            "a style in use must not be deleted"
        );
    }

    /// **Pins down the choice of rule for scanning references.**
    ///
    /// `draw:name`'s local name neither ends in `style-name` nor is
    /// `class-names`, so **a narrower local-name-based rule would be blind
    /// to it** and would judge `WW8Num1` as having zero references and
    /// delete it. The conservative token scan can see it, so it is not
    /// deleted. This test fails red if the rule is ever narrowed back to
    /// local-name matching.
    #[test]
    fn conservative_rule_sees_reference_in_non_style_name_attribute() {
        let styles = converted_styles("");
        let content = body(
            r#"<text:p><draw:frame xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" draw:name="WW8Num1"/></text:p>"#,
        );
        let execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(
            execution.metric.after, 1,
            "a token match on any attribute counts as a reference -- a local-name-based rule would miss this and delete it by mistake"
        );
        let rewritten = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(rewritten.contains("WW8Num1"));
    }

    /// **Pins down the scope of the reference scan.**
    ///
    /// The reference appears only in a part **other than** `content.xml`
    /// or `styles.xml`. If the scan were narrowed back to just those two
    /// parts, this test would fail red — that is exactly the gap this
    /// guards against.
    #[test]
    fn reference_may_appear_only_in_another_part() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let settings =
            br#"<?xml version="1.0" encoding="UTF-8"?><root><item name="WW8Num1"/></root>"#
                .to_vec();

        let without = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(
            without.metric.after, 0,
            "without looking at other parts, all three count as unreferenced and get deleted"
        );

        let with = execute_repair_operation(
            &content,
            &styles,
            &extra_with(vec![settings]),
            &converted_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(
            with.metric.after, 1,
            "a reference in another part must count, so that style survives"
        );
        let rewritten = String::from_utf8(with.rewritten[0].1.clone()).unwrap();
        assert!(rewritten.contains("WW8Num1"));
    }

    /// A candidate's own `style:name` declaration does not count as a
    /// reference to itself — otherwise nothing would ever be deletable.
    ///
    /// This looks obvious, but it is exactly where the first version of
    /// this operation's metric **silently failed**: the exclusion set
    /// compared different types (`bytes` vs `str`), so the `in` check was
    /// always false, every style ended up "referenced" by its own
    /// declaration, and the deletable count became 0.
    #[test]
    fn own_declaration_does_not_count_as_a_reference() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(
            execution.metric.after, 0,
            "if a style's own declaration counted as a reference, nothing would be deletable"
        );
    }

    /// **`A2`'s red path.**
    ///
    /// The old checker recomputed against an **empty** extra corpus and
    /// only required `removed ⊆ expected_doomed`. A name referenced only
    /// in another part would still fall within that upper bound, so **the
    /// wrongful deletion would still pass**. The postcondition now
    /// receives the same corpus as the selector and requires
    /// **equality**, so this must be blocked.
    #[test]
    fn a2_deletion_of_style_referenced_only_in_another_part_must_be_blocked() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let settings = br#"<?xml version="1.0"?><root><item name="WW8Num1"/></root>"#.to_vec();
        let corpus = extra_with(vec![settings]);

        // Normal path: `WW8Num1` survives because of the reference in settings.
        let honest =
            execute_repair_operation(&content, &styles, &corpus, &converted_op(), &control())
                .unwrap();
        assert_eq!(
            honest.metric.after, 1,
            "a reference in another part must keep it alive"
        );

        // Fabricated: run the path "as if there were no extra corpus", deleting it too.
        let rogue = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(
            rogue.metric.after, 0,
            "the fabricated path really did delete one extra"
        );

        let verdict = verify_repair_postconditions(
            &converted_op(),
            &content,
            &styles,
            &corpus,
            &rogue,
            &control(),
        );
        assert!(
            verdict.is_err(),
            "once the postcondition receives the full corpus, it must block this wrongful deletion: {verdict:?}"
        );
    }

    /// The converse: deleting too little must also be blocked (the other
    /// half of `removed == expected_doomed`).
    ///
    /// Blocking only over-deletion is not enough — `removed ⊂
    /// expected_doomed` would silently pass, which is exactly the shape of
    /// the old checker.
    #[test]
    fn a2_under_deletion_must_also_be_blocked() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let full = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .unwrap();
        // Fabricate an output that "only deleted part of it": use the original styles.xml as the result.
        let mut lazy = full.clone();
        lazy.rewritten = vec![("styles.xml".to_owned(), styles.clone())];
        let verdict = verify_repair_postconditions(
            &converted_op(),
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &lazy,
            &control(),
        );
        assert!(
            verdict.is_err(),
            "claiming a deletion happened when nothing was deleted must be blocked: {verdict:?}"
        );
    }

    /// **`A3`'s red path.**
    ///
    /// The candidate count really does drop from 3 to 0, but the
    /// **non-candidate** style `MyOwnStyle` in the output gets renamed.
    /// The old checker only compared the set of candidate names, so it
    /// returned `Ok(())`. Full-tree reconstruction equality must block
    /// this.
    #[test]
    fn a3_change_to_non_candidate_style_must_be_blocked() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let mut execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(execution.metric.before, 3);
        assert_eq!(
            execution.metric.after, 0,
            "the candidate count really did drop -- that is exactly the cover"
        );

        let tampered = String::from_utf8(execution.rewritten[0].1.clone())
            .unwrap()
            .replace("MyOwnStyle", "UserStyleChanged");
        execution.rewritten = vec![("styles.xml".to_owned(), tampered.into_bytes())];

        let verdict = verify_repair_postconditions(
            &converted_op(),
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        );
        assert!(
            verdict.is_err(),
            "even though the candidate count dropped, renaming a non-candidate style must still be blocked: {verdict:?}"
        );
    }

    /// **`A5`'s red path**: condition 3 (no new candidates may be added)
    /// previously had no test coverage.
    #[test]
    fn a5_output_adding_a_candidate_must_be_blocked() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let mut execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .unwrap();
        let injected = String::from_utf8(execution.rewritten[0].1.clone())
            .unwrap()
            .replace(
                "</office:styles>",
                r#"<style:style style:name="WW8NumInjected" style:family="paragraph"/></office:styles>"#,
            );
        execution.rewritten = vec![("styles.xml".to_owned(), injected.into_bytes())];
        let verdict = verify_repair_postconditions(
            &converted_op(),
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        );
        assert!(
            verdict.is_err(),
            "the output must not contain a candidate absent from the input: {verdict:?}"
        );
    }

    /// **`A4`'s red path**: a spreadsheet source must be rejected even when
    /// the request declares text.
    ///
    /// A production request against a spreadsheet used to return
    /// `exit_code=0`/`status=success`, with the output media type still
    /// written as text.
    #[test]
    fn a4_spreadsheet_source_must_be_rejected() {
        let styles = converted_styles("");
        let spreadsheet = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:automatic-styles/><office:body><office:spreadsheet/></office:body></office:document-content>"#
        )
        .into_bytes();
        let verdict = execute_repair_operation(
            &spreadsheet,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        );
        assert!(
            verdict.is_err(),
            "the request declaring text does not make the source text: {verdict:?}"
        );
        assert_eq!(
            verdict.unwrap_err().diagnostic().code.as_str(),
            "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED"
        );
    }

    /// **`A1`'s red path**: an XML part that cannot be read must cause the
    /// repair to be rejected.
    ///
    /// A well-formed UTF-16 XML document defeats the byte-sniffing
    /// heuristic this used to rely on. Handling this case was changed from
    /// an incidental **side effect** of fail-closed behavior into a
    /// **named rejection** — the code moved from the catch-all
    /// `REPAIR_PRECONDITION_UNSUPPORTED` to the specific
    /// `REPAIR_XML_ENCODING_UNSUPPORTED`, so a caller can tell "this
    /// document uses an encoding I don't support" apart from "this
    /// operation is broken."
    #[test]
    fn a1r2_unreadable_xml_part_must_reject_repair() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let mut utf16: Vec<u8> = vec![0xFF, 0xFE];
        for unit in r#"<root name="WW8Num1"/>"#.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        let verdict = execute_repair_operation(
            &content,
            &styles,
            &extra_with(vec![utf16]),
            &converted_op(),
            &control(),
        );
        assert!(
            verdict.is_err(),
            "an incomplete reference set cannot support any deletion; the whole repair must be rejected: {verdict:?}"
        );
        let error = verdict.unwrap_err();
        assert_eq!(
            error.diagnostic().code.as_str(),
            "REPAIR_XML_PART_UNREADABLE",
            "named rejection (rule D-3), not the catch-all code"
        );
        assert!(
            error
                .diagnostic()
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("extra0.xml")),
            "the diagnostic must name **which part** -- that is the only signal a caller can act on: {:?}",
            error.diagnostic().detail
        );
    }

    /// **The discriminating red path for condition 2 ("equality") (case
    /// `A3`).**
    ///
    /// The two earlier `a2` tests **still passed** under a `subset`
    /// mutation — not because the guard was still there, but because
    /// **the reconstruction arm fired instead**, and the test could not
    /// tell which one reported the error.
    ///
    /// This test constructs a case where both `subset` and reconstruction
    /// **pass**, and only "equality" catches it: the execution path
    /// deletes only a **strict subset** of what should be deleted, and the
    /// output is canonically serialized (so reconstruction equality
    /// holds).
    #[test]
    fn a3r2_under_deletion_with_well_formed_output_only_caught_by_equality() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");

        // Honest execution: all three candidates deleted.
        let honest = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(honest.metric.after, 0);

        // Lazy execution: only one deleted, and the output goes through the
        // same serialize path, so reconstruction equality still holds.
        let (mut xot, document) = parse(&styles, &control()).unwrap();
        let victim = converted_named_style_candidates(&xot, document)
            .into_iter()
            .find(|(_, name)| name == "WW8Num1")
            .map(|(node, _)| node)
            .expect("WW8Num1 must be among the candidates");
        xot.remove(victim).unwrap();
        let partial = serialize(&xot, document, &control()).unwrap();

        let mut lazy = honest.clone();
        lazy.rewritten = vec![("styles.xml".to_owned(), partial)];

        let verdict = verify_repair_postconditions(
            &converted_op(),
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &lazy,
            &control(),
        );
        assert!(
            verdict.is_err(),
            "the deleted set is a strict subset of what should be deleted -- both subset and reconstruction pass; only equality catches this: {verdict:?}"
        );
        let detail = verdict
            .unwrap_err()
            .diagnostic()
            .detail
            .clone()
            .unwrap_or_default();
        assert!(
            detail.contains("missing="),
            "the error must name **what was left undeleted**, not just a generic message: {detail}"
        );
    }

    /// Rule `E-7`: the `D-3` dichotomy only holds **when the corpus is
    /// actually consulted**.
    ///
    /// When there are zero candidates, this function returns early and
    /// never reaches `D-3`'s rejection loop — so a document with "zero
    /// candidates plus an unreadable part" takes the
    /// `REPAIR_METRIC_NOT_IMPROVED` path (no issue found, a termination
    /// signal), **not** `REPAIR_XML_PART_UNREADABLE` (an engine contract
    /// violation).
    ///
    /// This is intentional: rejecting a document where deletion could
    /// never have happened anyway would be a pure cost with zero safety
    /// benefit, so rule `D-3` is scoped accordingly. This test pins down
    /// that behavior so a future "fix" doesn't turn it into an
    /// unconditional rejection.
    ///
    /// Measured effect: the operation layer's **actual** rejection rate is
    /// 9/3,211, not 10 — 0.31% is the upper bound set by the
    /// classification domain.
    #[test]
    fn e7_unreadable_part_with_zero_candidates_does_not_reject_document() {
        use crate::package_update::ExtraParts;
        // office:styles has no fingerprinted styles at all, so the
        // candidate set is empty.
        let styles = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}"><office:styles><style:style style:name="MyOwnStyle" style:family="paragraph"/></office:styles></office:document-styles>"#
        ).into_bytes();
        let content = body("<text:p>x</text:p>");
        // A part declared as XML that cannot be read — if the binary split
        // applied unconditionally, it would reject the whole document.
        let unreadable = ExtraParts {
            declared_xml: vec![(
                "Basic/script-lb.xml".to_owned(),
                Ok(b"<!DOCTYPE library:library><library:library/>".to_vec()),
            )],
            undeclared: Vec::new(),
        };
        let execution =
            execute_repair_operation(&content, &styles, &unreadable, &converted_op(), &control())
                .expect(
                    "with zero candidates, an unreadable part must not reject the whole document",
                );
        assert_eq!(execution.metric.before, 0, "no candidates");
        assert_eq!(
            execution.metric.after, 0,
            "the metric did not improve, so `G-2` reports METRIC_NOT_IMPROVED rather than UNREADABLE"
        );
    }

    /// Negative control: **when there are candidates**, the same unreadable
    /// part **must** reject the whole document.
    ///
    /// Without this, the previous test could be misread as "an unreadable
    /// part is always harmless".
    ///
    /// **A note on the realism of the fixture path**: these two tests name
    /// the part `Basic/script-lb.xml`, which is a real LibreOffice file
    /// name, but **an entry with that prefix never reaches this code in
    /// production**: `inspect_package`'s `validate_forbidden_part()` returns
    /// `UNSUPPORTED_SCRIPT_PACKAGE` for anything under `basic/` or
    /// `scripts/`, long before `D-3` runs. These tests feed `ExtraParts`
    /// directly, so that gate does not apply and **the behaviour being
    /// tested is still correct** — but the reader should not conclude the
    /// path is reachable end to end. In real documents, macros that do reach
    /// `D-3` live under nested paths such as `Object N/Basic/`, which the
    /// prefix check does not match.
    #[test]
    fn e7_same_unreadable_part_with_candidates_must_reject_document() {
        use crate::package_update::ExtraParts;
        let styles = converted_styles(""); // three fingerprinted candidates
        let content = body("<text:p>x</text:p>");
        let unreadable = ExtraParts {
            declared_xml: vec![(
                "Basic/script-lb.xml".to_owned(),
                Ok(b"<!DOCTYPE library:library><library:library/>".to_vec()),
            )],
            undeclared: Vec::new(),
        };
        // **The entry point matters**: `measure_repair_metric`'s metric is
        // the candidate count, which only reads `styles.xml` and **never
        // consults the corpus** — so it never rejects (it returns `Ok(3)`
        // here). The corpus is consulted by `execute` and by the
        // postcondition. That makes the domain of this rule narrower still:
        // the binary split applies not merely when the operation needs the
        // corpus, but when **this particular call** actually uses it.
        assert!(
            measure_repair_metric(&converted_op(), &content, &styles, &unreadable, &control())
                .is_ok(),
            "the metric path does not consult the corpus, so an unreadable part does not affect it — this assertion records that fact"
        );
        let verdict =
            execute_repair_operation(&content, &styles, &unreadable, &converted_op(), &control());
        let error = verdict.expect_err(
            "with candidates present, execute must reject because of the unreadable part",
        );
        assert_eq!(
            error.diagnostic().code.as_str(),
            "REPAIR_XML_PART_UNREADABLE"
        );
    }

    /// Failing paths for the document-family criterion: position,
    /// cardinality, and the family list, each pinned separately.
    ///
    /// An earlier version located the body with `descendants`, so a decoy
    /// `office:text` nested inside a spreadsheet body — or under a foreign
    /// wrapper — was accepted; the current criterion (direct children of
    /// `office:body`) must reject every one of these. Two of the shapes
    /// below were already rejected by the earlier version; they are pinned
    /// anyway so that a future "fix" cannot loosen them.
    #[test]
    fn four_constructions_all_rejected() {
        fn wrap(root_open: &str, inner: &str, root_close: &str) -> Vec<u8> {
            format!(r#"<?xml version="1.0" encoding="UTF-8"?>{root_open}{inner}{root_close}"#)
                .into_bytes()
        }
        let ns = format!(
            r#" xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}""#
        );
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "foreign root wrapper",
                wrap(
                    &format!("<wrapper{ns}>"),
                    "<office:body><office:text/></office:body>",
                    "</wrapper>",
                ),
            ),
            (
                "body nested inside a foreign wrapper",
                wrap(
                    &format!("<office:document-content{ns}>"),
                    "<wrapper><office:body><office:text/></office:body></wrapper>",
                    "</office:document-content>",
                ),
            ),
            (
                "chart + text: two family children",
                wrap(
                    &format!("<office:document-content{ns}>"),
                    "<office:body><office:chart/><office:text/></office:body>",
                    "</office:document-content>",
                ),
            ),
            (
                "image family (missing from the earlier list)",
                wrap(
                    &format!("<office:document-content{ns}>"),
                    "<office:body><office:image/></office:body>",
                    "</office:document-content>",
                ),
            ),
            (
                "database family (likewise)",
                wrap(
                    &format!("<office:document-content{ns}>"),
                    "<office:body><office:database/></office:body>",
                    "</office:document-content>",
                ),
            ),
        ];
        for (label, xml) in &cases {
            let (xot, document) = parse(xml, &control()).unwrap();
            let verdict = check_text_body(&xot, document);
            assert!(verdict.is_err(), "{label}: must be rejected");
        }
        // Negative control: a legitimate document is still accepted.
        let ok = wrap(
            &format!("<office:document-content{ns}>"),
            "<office:body><office:text/></office:body>",
            "</office:document-content>",
        );
        let (xot, document) = parse(&ok, &control()).unwrap();
        assert!(
            check_text_body(&xot, document).is_ok(),
            "a legitimate text document must not be rejected"
        );
    }

    /// The consequence chain of a corpus that is one entry short, on the
    /// postcondition path.
    ///
    /// This covers the failing case on the path without downstream masking.
    /// It was once argued that this chain is unreachable because a
    /// downstream check masks it; that turned out to be true only on the
    /// execution path. The postcondition **runs the selector again
    /// itself**, and on that path (i) the control is a **fresh** clock and
    /// flag created by `postcondition_control()` (an external cancellation
    /// cannot reach this construction; the only reachable control condition
    /// is its own deadline), and (ii) **the set comparison happens before
    /// the rebuild arm's `serialize`**, with no `control.check()` in
    /// between. So the execution path has downstream masking; **the
    /// postcondition path does not**.
    #[test]
    fn g2_postcondition_names_failure_when_corpus_is_short_one_document() {
        use crate::package_update::ExtraParts;
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);
        // `WW_TextBody`'s only reference lives in an undeclared extra part.
        let full = ExtraParts {
            declared_xml: Vec::new(),
            undeclared: vec![br#"<?xml version="1.0"?><r n="WW_TextBody"/>"#.to_vec()],
        };
        let execution =
            execute_repair_operation(&content, &styles, &full, &converted_op(), &control())
                .expect("the operation should succeed with the full corpus");
        // Verify the postcondition with **the same full corpus**: passes.
        verify_repair_postconditions(
            &converted_op(),
            &content,
            &styles,
            &full,
            &execution,
            &control(),
        )
        .expect("recomputing with the same corpus yields an equal set, so it passes");

        // Verify the same output with a corpus **missing that one entry**:
        // a named failure that says what was under-deleted.
        let short = ExtraParts::default();
        let error = verify_repair_postconditions(
            &converted_op(),
            &content,
            &styles,
            &short,
            &execution,
            &control(),
        )
        .expect_err(
            "a corpus short by one entry enlarges the recomputed doomed set, so equality breaks",
        );
        assert_eq!(
            error.diagnostic().code.as_str(),
            "REPAIR_POSTCONDITION_FAILED"
        );
        let detail = error.diagnostic().detail.clone().unwrap_or_default();
        assert!(
            detail.contains("missing=") && detail.contains("WW_TextBody"),
            "must say **what was under-deleted**, not just that something was: {detail}"
        );
    }

    /// **Anything cited as a masking fact must have its own test.**
    ///
    /// Several "this check is redundant" arguments hung on the claim that
    /// the `serialize(…, control)?` call after the selector returns consumes
    /// the same control and would catch anything missed upstream. Replacing
    /// that control with a fresh one turned **no test red** — the guard
    /// being cited to justify not guarding four other arms was itself
    /// unguarded.
    ///
    /// `serialize` is shared by **three** repair operations, two of them in
    /// production, so the blast radius is wider than any single operation.
    #[test]
    fn g4_serialize_and_parse_control_coupling_each_have_a_red_path() {
        let doc = body("<text:p>x</text:p>");
        let cancelled = control();
        cancelled
            .cancellation_handle()
            .store(true, std::sync::atomic::Ordering::Release);

        // `parse`: a control that has already fired must yield the control
        // code.
        assert_eq!(
            parse(&doc, &cancelled)
                .unwrap_err()
                .diagnostic()
                .code
                .as_str(),
            "CANCELLED",
            "`parse` must consult the control passed in — every control condition on the `D-3`/`D-4` paths flows out through it"
        );

        // `serialize`: likewise. Obtain a tree with a healthy control first,
        // then serialize it with the cancelled one.
        let (xot, document) = parse(&doc, &control()).unwrap();
        assert_eq!(
            serialize(&xot, document, &cancelled)
                .unwrap_err()
                .diagnostic()
                .code
                .as_str(),
            "CANCELLED",
            "`serialize` must consult the control passed in — the whole masking argument for the execution path hangs on this"
        );
    }

    /// The selector's two arms for `content.xml`.
    ///
    /// Turning `parse(content_xml, control)?` into a silent skip did not
    /// turn any existing test red — yet what gets swallowed there is **the
    /// entire `content.xml` corpus**, not a single extra part. On the
    /// production path this is unreachable only because
    /// `check_text_document_family` runs earlier inside
    /// `measure_repair_metric_side`; **this test does not rely on that**,
    /// and instead calls the selector directly so the arm is always
    /// reachable.
    ///
    /// Likewise, replacing the control passed at that point with a fresh
    /// one turned nothing red; the second half pins that too.
    #[test]
    fn g4_selector_has_two_arms_for_content_xml() {
        use crate::package_update::ExtraParts;
        let styles_bytes = converted_styles("");
        let (styles_xot, styles_doc) = parse(&styles_bytes, &control()).unwrap();

        // An unreadable `content.xml` must be a named failure, **never** a
        // silent skip.
        let error = unreferenced_converted_named_styles(
            &styles_xot,
            styles_doc,
            b"<!DOCTYPE r><r/>",
            &ExtraParts::default(),
            &control(),
        )
        .expect_err(
            "an unreadable `content.xml` must be a named failure — it is the bulk of the corpus",
        );
        assert_eq!(error.diagnostic().code.as_str(), "XML_DTD_FORBIDDEN");

        // That call site must consult the control **passed in**.
        let cancelled = control();
        cancelled
            .cancellation_handle()
            .store(true, std::sync::atomic::Ordering::Release);
        let error = unreferenced_converted_named_styles(
            &styles_xot,
            styles_doc,
            &body("<text:p>x</text:p>"),
            &ExtraParts::default(),
            &cancelled,
        )
        .expect_err("the selector must stop immediately once cancelled");
        assert_eq!(error.diagnostic().code.as_str(), "CANCELLED");
    }

    /// **The one surviving mutant from a mutation-testing sweep**:
    /// `needs_reference_corpus -> true`.
    ///
    /// A mutation to `-> false` (silently breaking the full-corpus path) is
    /// already caught elsewhere. **The other direction was untested**:
    /// making it return `true` for **every** operation was the one mutant,
    /// out of 22, that survived.
    ///
    /// That is not a safety problem (a larger corpus can only delete less),
    /// but it defeats **the only reason this flag exists** — the function's
    /// own docs say plainly that the flag exists so that operations which
    /// don't need it are not forced to pay this cost. For a package with
    /// 10,000 entries, collecting every entry is not free.
    /// **A switch that exists purely to save cost, with nothing checking
    /// that it actually saves it, is a gap worth closing.**
    #[test]
    fn needs_reference_corpus_is_true_for_exactly_one_operation() {
        assert!(
            RepairOperation::DeleteUnusedConvertedNamedStyles.needs_reference_corpus(),
            "this operation is the one that needs the full-package scan domain"
        );
        // **Closed by the compiler, not by an enumerated list.**
        //
        // An earlier version of this test enumerated four **instances** and
        // missed the `ExperimentalDropUnusedParagraphStyles` variant; worse,
        // that enumeration was **not closed** — adding a new
        // `RepairOperation` variant would not turn anything red, so the
        // universal claim in the test's name would silently become false.
        //
        // The `match` below is **exhaustive**: adding a variant without
        // handling it here fails to compile. That is the kind of closure
        // this test needs, and it is achieved with the compiler's existing
        // exhaustiveness check, not a new mechanism.
        for family in [StyleFamily::Paragraph, StyleFamily::Text] {
            for other in [
                RepairOperation::DeleteUnusedAutomaticStyles {
                    style_family: family,
                },
                RepairOperation::ConvergeDuplicateAutomaticStyles {
                    style_family: family,
                },
                RepairOperation::ExperimentalDropUnusedParagraphStyles {
                    sabotage_part: None,
                },
            ] {
                assert!(
                    !other.needs_reference_corpus(),
                    "{other:?} only reads content.xml -- building the full-package corpus for it \
                     would be a wasted O(N) cost, and avoiding exactly that cost is the only \
                     reason this flag exists"
                );
            }
        }
        assert!(
            !RepairOperation::DeleteDuplicateAutomaticStyleDefinitions {
                style_family: StyleFamily::TableCell,
            }
            .needs_reference_corpus(),
            "definition deduplication scans content.xml and styles.xml directly"
        );
        assert!(!RepairOperation::BindDocumentSettings.needs_reference_corpus());
        assert!(!RepairOperation::CompleteLayoutGrid.needs_reference_corpus());
        assert!(
            !RepairOperation::DisableExternalLeadingUnderWordGridMetrics.needs_reference_corpus()
        );
        // **Exhaustiveness gate**: adding a variant makes this `match` fail
        // to compile, forcing a look back at this test.
        fn assert_every_variant_is_covered_above(op: &RepairOperation) {
            match op {
                RepairOperation::DeleteUnusedAutomaticStyles { .. }
                | RepairOperation::ConvergeDuplicateAutomaticStyles { .. }
                | RepairOperation::DeleteDuplicateAutomaticStyleDefinitions { .. }
                | RepairOperation::ExperimentalDropUnusedParagraphStyles { .. }
                | RepairOperation::RenameConvertedNamedStyles
                | RepairOperation::DeleteUnusedConvertedNamedStyles
                | RepairOperation::BindDocumentSettings
                | RepairOperation::CompleteLayoutGrid
                | RepairOperation::DisableExternalLeadingUnderWordGridMetrics => {}
            }
        }
        assert_every_variant_is_covered_above(&RepairOperation::DeleteUnusedConvertedNamedStyles);
    }

    /// Failing path for the `styles.xml` half of the carve-out.
    ///
    /// The collection layer unconditionally excludes `content.xml` and
    /// `styles.xml` from the extra-parts corpus on the grounds that their
    /// tokens are **already in** the corpus via the selector's own reads.
    /// Removing the line that merges `styles.xml` into the selector's corpus
    /// turned no existing test red, yet a candidate referenced only from
    /// inside `styles.xml` would then be **wrongly deleted**. The
    /// `content.xml` half already had three tests guarding it; this half had
    /// none.
    ///
    /// The existing exclusion test only asserted that the exclusion
    /// **happens**, not that the other path **actually exists** — this test
    /// pins the latter.
    #[test]
    fn a1_candidate_referenced_within_styles_must_not_be_deleted() {
        use crate::package_update::ExtraParts;
        // `MyOwnStyle` points at candidate `WW8Num2` via
        // `style:list-style-name`; neither `content.xml` nor any extra part
        // mentions it. The only reference is inside `styles.xml`.
        let styles = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:styles><style:style style:name="WW8Num1" style:family="paragraph"/><text:list-style style:name="WW8Num2"/><style:style style:name="MyOwnStyle" style:family="paragraph" style:list-style-name="WW8Num2"/></office:styles></office:document-styles>"#
        ).into_bytes();
        let content = body("<text:p>x</text:p>");
        let execution = execute_repair_operation(
            &content,
            &styles,
            &ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .expect("a legitimate source must not fail the operation");
        assert_eq!(
            execution.metric.before, 2,
            "the candidates are WW8Num1 and WW8Num2"
        );
        assert_eq!(
            execution.metric.after, 1,
            "`WW8Num2`'s only reference is inside `styles.xml` — it must survive. \
             If this becomes 0, the selector did not merge `styles.xml` into the corpus, \
             and the collection layer's unconditional exclusion of it loses its justification"
        );
        let rewritten = &execution.rewritten[0].1;
        let text = std::str::from_utf8(rewritten).unwrap();
        assert!(
            text.contains("WW8Num2"),
            "the referenced candidate must remain in the output"
        );
        assert!(
            !text.contains("WW8Num1"),
            "the zero-reference candidate must still be deleted — otherwise this test is vacuous"
        );
    }

    /// **The binary split for declared-XML entries: one passing path, two
    /// failing paths, and no third outcome.**
    ///
    /// Passing: an entry declared as XML that parses has its attribute
    /// tokens **actually enter the corpus** and prevent a deletion.
    /// Failure one: the payload could not be obtained at all
    /// (`ReadFailed`). Failure two: the parse arm rejects it.
    /// **There is no silent-skip arm** — that sentence is the actual safety
    /// property of `D-3`; a taxonomy of failure reasons never carried it.
    #[test]
    fn f1_b1_binary_split_has_only_three_outcomes() {
        use crate::package_update::{ExtraParts, UnreadableReason};
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");

        // Passing: it parses, so its tokens enter the corpus, so the
        // candidate it references survives.
        let readable = br#"<?xml version="1.0"?><r n="WW8Num1"/>"#.to_vec();
        let execution = execute_repair_operation(
            &content,
            &styles,
            &ExtraParts {
                declared_xml: vec![("extra0.xml".to_owned(), Ok(readable))],
                undeclared: Vec::new(),
            },
            &converted_op(),
            &control(),
        )
        .expect("a declared part that parses must not fail the operation");
        assert_eq!(execution.metric.before, 3);
        assert_eq!(
            execution.metric.after, 1,
            "a style referenced from another part must survive"
        );

        // Failure one: the payload arm.
        let error = execute_repair_operation(
            &content,
            &styles,
            &ExtraParts {
                declared_xml: vec![("extra0.xml".to_owned(), Err(UnreadableReason::ReadFailed))],
                undeclared: Vec::new(),
            },
            &converted_op(),
            &control(),
        )
        .expect_err("an unobtainable payload must be a named failure, not a silent skip");
        assert_eq!(
            error.diagnostic().code.as_str(),
            "REPAIR_XML_PART_UNREADABLE"
        );

        // Failure two: the parse arm.
        let error = execute_repair_operation(
            &content,
            &styles,
            &ExtraParts {
                declared_xml: vec![("extra0.xml".to_owned(), Ok(b"<r name=\"WW8Num1\"".to_vec()))],
                undeclared: Vec::new(),
            },
            &converted_op(),
            &control(),
        )
        .expect_err("a parse failure must be a named failure");
        assert_eq!(
            error.diagnostic().code.as_str(),
            "REPAIR_XML_PART_UNREADABLE"
        );
    }

    /// Underlying parse-failure codes are carried verbatim into `detail`,
    /// one row per code.
    ///
    /// The table below lists the underlying XML-format codes currently
    /// reachable on this path, purely for reference. Each row is a
    /// constructed failing case that asserts both the public code and that
    /// `detail` carries the underlying code verbatim.
    ///
    /// **What this test pins down is "the currently reachable set is
    /// carried verbatim", not "these are the only possible underlying
    /// causes".** The set of possible causes is owned by the XML layer and
    /// can grow from unrelated work without making any bounded check here
    /// fail, so this table does not try to be exhaustive, and a future new
    /// code is not a failure of this contract: the wrapper carries verbatim
    /// whatever code comes out, which is a structural property, not a fixed
    /// enumeration.
    ///
    /// `XML_LIMIT_*` is **deliberately not in this table** -- those pass
    /// through unchanged instead of being relabeled; see the next test.
    #[test]
    fn f1_b2_underlying_code_goes_verbatim_into_detail() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let deep_ok = br#"<?xml version="1.0"?><r/>"#.to_vec();
        let _ = deep_ok;
        let cases: Vec<(&str, &str, Vec<u8>)> = vec![
            ("raw bytes not UTF-8", "XML_ENCODING_UNSUPPORTED", vec![0xFFu8, 0xFE, 0x3C, 0x00]),
            ("declaration not UTF-8", "XML_ENCODING_UNSUPPORTED",
             br#"<?xml version="1.0" encoding="ISO-8859-1"?><r/>"#.to_vec()),
            ("DTD", "XML_DTD_FORBIDDEN", br#"<!DOCTYPE r><r/>"#.to_vec()),
            ("XInclude", "XML_EXTERNAL_INPUT_FORBIDDEN",
             br#"<?xml version="1.0"?><r xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="x.xml"/></r>"#.to_vec()),
            ("general entity", "XML_EXTERNAL_INPUT_FORBIDDEN",
             br#"<?xml version="1.0"?><r>&foo;</r>"#.to_vec()),
            ("malformed", "XML_MALFORMED", br#"<r name="WW8Num1""#.to_vec()),
            ("illegal QName", "XML_ILLEGAL_QNAME", br#"<?xml version="1.0"?><a:b:c/>"#.to_vec()),
            ("illegal character", "XML_ILLEGAL_CHARACTER", b"<?xml version=\"1.0\"?><r>\x01</r>".to_vec()),
            ("unbound prefix", "XML_UNBOUND_PREFIX", br#"<?xml version="1.0"?><p:r/>"#.to_vec()),
            ("duplicate expanded attribute", "XML_DUPLICATE_EXPANDED_ATTRIBUTE",
             br#"<?xml version="1.0"?><r xmlns:a="u" xmlns:b="u" a:x="1" b:x="2"/>"#.to_vec()),
            // **An empty file** is reachable too -- the tree-parse stage is not just a theoretical gap.
            ("empty part", "XML_TREE_PARSE_FAILED", Vec::new()),
            ("two root elements", "XML_TREE_PARSE_FAILED", br#"<?xml version="1.0"?><a/><b/>"#.to_vec()),
        ];
        let distinct: BTreeSet<&str> = cases.iter().map(|(_, code, _)| *code).collect();
        // **This assertion only constrains the table's own row count** -- it
        // does NOT guarantee "the table matches some external reference list
        // of nine codes", nor "the reachable set is exactly nine codes".
        // Swapping one row for another without changing the count would not
        // fail this test; that stronger claim was never actually made.
        assert_eq!(
            distinct.len(),
            9,
            "the table's own row count must be nine -- exact equality with the reference list of nine codes is maintained by human review, not guaranteed by this assertion: {distinct:?}"
        );

        for (label, expected, bytes) in cases {
            let verdict = execute_repair_operation(
                &content,
                &styles,
                &extra_with(vec![bytes]),
                &converted_op(),
                &control(),
            );
            let error = verdict.expect_err(&format!("{label}: must fail by name"));
            assert_eq!(
                error.diagnostic().code.as_str(),
                "REPAIR_XML_PART_UNREADABLE",
                "{label}: the public code for a document-side rejection"
            );
            let detail = error.diagnostic().detail.clone().unwrap_or_default();
            assert!(
                detail.contains(expected),
                "{label}: `detail` must carry the underlying code {expected} verbatim, got {detail:?}"
            );
            assert!(
                detail.contains("extra0.xml"),
                "{label}: `detail` must name which part it is, got {detail:?}"
            );
        }

        // The payload arm also carries the reason identifier and the part name.
        let error = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts {
                declared_xml: vec![(
                    "Basic/lib.xml".to_owned(),
                    Err(crate::package_update::UnreadableReason::ReadFailed),
                )],
                undeclared: Vec::new(),
            },
            &converted_op(),
            &control(),
        )
        .expect_err("payload arm");
        let detail = error.diagnostic().detail.clone().unwrap_or_default();
        assert!(
            detail.contains("ReadFailed") && detail.contains("Basic/lib.xml"),
            "{detail:?}"
        );
    }

    /// The best-effort arm for undeclared entries must not swallow resource
    /// or control conditions either.
    ///
    /// What it is allowed to skip is a **document-side** read failure;
    /// running out of the time/resource budget is not a property of the
    /// document. An earlier version's `if let Ok` swallowed both together,
    /// so the reference corpus silently came up one entry short, and the
    /// failure only surfaced later as a postcondition violation that looked
    /// like an engine bug.
    #[test]
    fn b3_no_claim_arm_must_not_swallow_resource_and_control_errors() {
        use crate::package_update::ExtraParts;
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        // A document-side read failure is skipped without raising a diagnostic or failing the operation.
        let execution = execute_repair_operation(
            &content,
            &styles,
            &ExtraParts {
                declared_xml: Vec::new(),
                undeclared: vec![b"<r name=\"WW8Num1\"".to_vec()],
            },
            &converted_op(),
            &control(),
        )
        .expect("an undeclared entry that cannot be read must not reject the whole document");
        assert_eq!(
            execution.metric.after, 0,
            "that part's tokens do not join the corpus (best-effort arm)"
        );

        // A resource limit must **pass through unchanged**, not be swallowed by the best-effort arm.
        let deep = {
            let mut s = String::from(r#"<?xml version="1.0"?>"#);
            for _ in 0..300 {
                s.push_str("<a>");
            }
            for _ in 0..300 {
                s.push_str("</a>");
            }
            s.into_bytes()
        };
        let execution = execute_repair_operation(
            &content, &styles,
            &ExtraParts { declared_xml: Vec::new(), undeclared: vec![deep] },
            &converted_op(), &control(),
        ).expect("an **undeclared** part that exceeds the depth limit is a document-side property and must be skipped, not fail the whole operation");
        assert_eq!(
            execution.metric.after, 0,
            "that part's tokens do not join the corpus"
        );

        // **Exercising the extracted handler function directly** -- an
        // end-to-end construction would need the budget to expire partway
        // through parsing *this specific arm*, which is timing-dependent
        // and not something a deterministic test should rely on. An
        // earlier attempt used a pre-cancelled control for an end-to-end
        // assertion, but that construction actually failed earlier, inside
        // `parse(content_xml)` -- it was testing a proxy, not the actual
        // claim.
        let healthy = control();
        assert!(
            undeclared_part_failure(PackageError::code("XML_MALFORMED"), &healthy).is_ok(),
            "a document-side failure with a healthy budget is skipped; this arm makes no completeness claim"
        );
        // `XML_LIMIT_*` is **deliberately not passed through**: nesting
        // depth is a property of the document, and the rule for
        // document-side failures here is "unreadable means skip it".
        assert!(
            undeclared_part_failure(PackageError::code("XML_LIMIT_DEPTH"), &healthy).is_ok(),
            "a resource **limit** is a document-side property, so this arm skips it -- only control conditions pass through unchanged"
        );
        // A control-class code together with a **healthy** control must
        // pass through unchanged.
        //
        // The sibling function that handles declared-XML parse failures
        // already had this coverage; this function was missing it. Without
        // these two assertions, disabling this arm entirely, or narrowing
        // the pass-through set to only `Cancelled` (excluding
        // `DEADLINE_EXCEEDED`), would not be caught by the existing test
        // suite.
        //
        // **This is a genuine coverage gap, not an equivalent mutant**: the
        // scope being checked here is this module's own acceptance form
        // (exercising the extracted function directly, with a
        // deterministic failing construction), not reachability from a
        // production code path. A change that a cheap test within that
        // scope can catch is a missing test, not a change with no
        // observable effect.
        for code in ["CANCELLED", "DEADLINE_EXCEEDED"] {
            assert_eq!(
                undeclared_part_failure(PackageError::code(code), &healthy)
                    .unwrap_err()
                    .diagnostic()
                    .code
                    .as_str(),
                code,
                "a control-class code must pass through unchanged, regardless of whether the current control is healthy"
            );
        }

        // **The half of this rule that does not depend on the code's
        // name**: even a code the classifier does not recognize
        // (represented here by a document-side code) must still pass
        // through if the budget has actually run out, rather than being
        // silently skipped.
        let cancelled = control();
        cancelled
            .cancellation_handle()
            .store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(
            undeclared_part_failure(PackageError::code("XML_MALFORMED"), &cancelled)
                .unwrap_err()
                .diagnostic()
                .code
                .as_str(),
            "CANCELLED",
            "must not be silently skipped when the budget has run out -- this does not depend on the code's name, so it is not affected by naming drift"
        );
    }

    /// Resource and control conditions are not part of the document-side
    /// rejection domain.
    ///
    /// An earlier version relabeled **every** error coming out of
    /// `parse()`, so the same document-side condition (deep nesting) would
    /// get a different exit code depending on which part it occurred in --
    /// an inconsistency with no defensible reading. Control conditions
    /// fared even worse: they were relabeled with the false statement "the
    /// parser rejected it", and `CANCELLED`'s `retryable: true` got turned
    /// into `false`.
    #[test]
    fn f1_b3_resource_and_control_errors_pass_through() {
        use crate::package_update::{ExtraParts, UnreadableReason};
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");

        // 1. Depth limit: end-to-end, deterministic construction.
        let deep = {
            let mut s = String::from(r#"<?xml version="1.0"?>"#);
            for _ in 0..300 {
                s.push_str("<a>");
            }
            for _ in 0..300 {
                s.push_str("</a>");
            }
            s.into_bytes()
        };
        let error = execute_repair_operation(
            &content,
            &styles,
            &extra_with(vec![deep]),
            &converted_op(),
            &control(),
        )
        .expect_err("exceeding the depth limit must fail");
        assert_eq!(
            error.diagnostic().code.as_str(),
            "XML_LIMIT_DEPTH",
            "a resource condition must pass through unchanged, not be relabeled as an operation-facing code"
        );
        assert_eq!(
            error.diagnostic().part.as_deref(),
            Some("extra0.xml"),
            "`enforce_limit()` hardcodes content.xml; when passing the error through, the real part name must still be filled in"
        );

        // 2. Single-entry size limit: the payload arm, same code as when content.xml goes through read_part().
        let error = execute_repair_operation(
            &content,
            &styles,
            &ExtraParts {
                declared_xml: vec![(
                    "Big.xml".to_owned(),
                    Err(UnreadableReason::ResourceLimit {
                        actual: 9,
                        allowed: 8,
                    }),
                )],
                undeclared: Vec::new(),
            },
            &converted_op(),
            &control(),
        )
        .expect_err("exceeding the single-entry limit must fail");
        assert_eq!(
            error.diagnostic().code.as_str(),
            "LIMIT_ENTRY_SIZE_EXCEEDED"
        );
        assert_eq!(error.diagnostic().part.as_deref(), Some("Big.xml"));
        assert_eq!(error.diagnostic().actual, Some(9));
        assert_eq!(error.diagnostic().allowed, Some(8));
        // The `limit` field name is serialized into the protocol output, so
        // it must match the existing convention used elsewhere: the
        // declared size uses `entryUncompressedBytes`, while the actual
        // streamed amount uses `entryActualUncompressedBytes`.
        assert_eq!(
            error.diagnostic().limit.as_deref(),
            Some("entryUncompressedBytes")
        );

        // 3/4. Deadline and cancellation: exercising the extracted
        // remapping function directly.
        //
        // **Why not end-to-end**: reaching the specific check that used to
        // get relabeled requires the deadline to expire partway through
        // parsing a *single part* (the check at the top of the loop always
        // passed through unchanged), which needs a timing-dependent
        // construction -- not something a permanent test suite should rely
        // on to avoid flakiness.
        for code in ["DEADLINE_EXCEEDED", "CANCELLED"] {
            let passed =
                declared_xml_parse_failure("Big.xml", PackageError::new(Diagnostic::error(code)));
            assert_eq!(
                passed.diagnostic().code.as_str(),
                code,
                "a control-class code must be let through unchanged -- overwriting it would tell the caller \"the document could not be read\", which is false"
            );
            // `part` is a property of the **core layer**. The protocol
            // layer does not attach a diagnostic to control-class
            // conditions, so this assertion is not a claim about the
            // protocol layer.
            assert_eq!(passed.diagnostic().part.as_deref(), Some("Big.xml"));
        }

        // Negative control: a format-class error is **still** relabeled,
        // otherwise all four cases above could be satisfied by an
        // unconditional pass-through.
        let relabelled = declared_xml_parse_failure(
            "Big.xml",
            PackageError::new(Diagnostic::error("XML_MALFORMED")),
        );
        assert_eq!(
            relabelled.diagnostic().code.as_str(),
            "REPAIR_XML_PART_UNREADABLE"
        );
    }

    /// The same malformed bytes are handled differently depending on
    /// **how the manifest declares that entry** — that declaration is the
    /// pivot the whole contract turns on.
    ///
    /// An earlier version of this rule ignored every malformed-UTF-8 part
    /// unconditionally (a fail-open boundary). That domain turned out to be
    /// **too wide**: ignoring an entry the manifest declares as XML can
    /// wrongly delete a style that entry references.
    #[test]
    fn disposition_of_identical_bytes_is_decided_by_manifest_declaration() {
        use crate::package_update::ExtraParts;
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let malformed = b"<root name=\"WW8Num1\"".to_vec(); // unclosed

        // Declared as XML by the manifest ⇒ unreadable ⇒ **the whole
        // operation is refused with a named code**.
        let declared = ExtraParts {
            declared_xml: vec![("extra0.xml".to_owned(), Ok(malformed.clone()))],
            undeclared: Vec::new(),
        };
        let verdict =
            execute_repair_operation(&content, &styles, &declared, &converted_op(), &control());
        let error = verdict.expect_err("declared as XML and unreadable => must be refused");
        assert_eq!(
            error.diagnostic().code.as_str(),
            "REPAIR_XML_PART_UNREADABLE"
        );

        // Not declared as XML by the manifest ⇒ skipped, **does not** reject
        // the whole document, and makes no completeness claim.
        let undeclared = ExtraParts {
            declared_xml: Vec::new(),
            undeclared: vec![malformed],
        };
        let execution =
            execute_repair_operation(&content, &styles, &undeclared, &converted_op(), &control())
                .expect("unreadable and not declared as XML must not reject the whole document");
        assert_eq!(
            execution.metric.after, 0,
            "a reference inside that part does not join the corpus — this arm makes no completeness claim"
        );
    }

    /// Monotonicity: an entry not declared as XML but that parses
    /// successfully is still **included** in the corpus, so the
    /// zero-reference set can only shrink, never grow — scanning more can
    /// only delete less, never delete something it shouldn't.
    #[test]
    fn no_claim_arm_readable_bytes_still_included_in_corpus() {
        use crate::package_update::ExtraParts;
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let hidden = br#"<?xml version="1.0"?><r n="WW8Num1"/>"#.to_vec();
        let execution = execute_repair_operation(
            &content,
            &styles,
            &ExtraParts {
                declared_xml: Vec::new(),
                undeclared: vec![hidden],
            },
            &converted_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(
            execution.metric.after, 1,
            "readable content is included -- scanning more can only delete less; this arm makes no completeness claim, but that does not mean it has no effect"
        );
    }

    #[test]
    fn family_criterion_position_and_cardinality() {
        fn doc(body_inner: &str) -> Vec<u8> {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:automatic-styles/>{body_inner}</office:document-content>"#
            )
            .into_bytes()
        }
        let cases = [
            (
                "a genuine text document",
                "<office:body><office:text/></office:body>",
                true,
            ),
            // **This is the key case**: an earlier version incorrectly accepted it.
            (
                "one body with two family children",
                "<office:body><office:spreadsheet/><office:text/></office:body>",
                false,
            ),
            (
                "two body elements",
                "<office:body><office:spreadsheet/></office:body><office:body><office:text/></office:body>",
                false,
            ),
            (
                "a nested body",
                "<office:body><office:spreadsheet><office:body><office:text/></office:body></office:spreadsheet></office:body>",
                false,
            ),
            ("body with no family child", "<office:body/>", false),
            (
                "spreadsheet",
                "<office:body><office:spreadsheet/></office:body>",
                false,
            ),
        ];
        for (label, inner, expect_ok) in cases {
            let (xot, document) = parse(&doc(inner), &control()).unwrap();
            let verdict = check_text_body(&xot, document);
            assert_eq!(
                verdict.is_ok(),
                expect_ok,
                "{label}: expected {}, got {:?}",
                if expect_ok { "accept" } else { "reject" },
                verdict
                    .as_ref()
                    .err()
                    .map(|e| e.diagnostic().detail.clone())
            );
        }
    }

    #[test]
    fn all_three_operations_reject_spreadsheet_with_decoy_office_text() {
        let decoy = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:automatic-styles/><office:body><office:spreadsheet><office:text/></office:spreadsheet></office:body></office:document-content>"#
        )
        .into_bytes();
        let styles = converted_styles("");

        for (label, op) in [
            ("converted_named", converted_op()),
            (
                "delete",
                RepairOperation::DeleteUnusedAutomaticStyles {
                    style_family: StyleFamily::Paragraph,
                },
            ),
            (
                "converge",
                RepairOperation::ConvergeDuplicateAutomaticStyles {
                    style_family: StyleFamily::Paragraph,
                },
            ),
        ] {
            let verdict = measure_repair_metric(
                &op,
                &decoy,
                &styles,
                &crate::package_update::ExtraParts::default(),
                &control(),
            );
            assert!(verdict.is_err(), "{label}: the decoy must be rejected");
            assert_eq!(
                verdict.unwrap_err().diagnostic().code.as_str(),
                "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED",
                "{label}"
            );
        }
    }

    #[test]
    fn automatic_style_repairs_accept_a_presentation_body() {
        let presentation = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:automatic-styles/><office:body><office:presentation/></office:body></office:document-content>"#
        )
        .into_bytes();
        let styles = converted_styles("");
        for operation in [
            RepairOperation::DeleteUnusedAutomaticStyles {
                style_family: StyleFamily::Paragraph,
            },
            RepairOperation::ConvergeDuplicateAutomaticStyles {
                style_family: StyleFamily::Paragraph,
            },
        ] {
            let verdict = measure_repair_metric(
                &operation,
                &presentation,
                &styles,
                &crate::package_update::ExtraParts::default(),
                &control(),
            );
            assert!(
                verdict.is_ok(),
                "{} must accept a presentation body: {verdict:?}",
                operation.name(),
            );
        }
    }

    #[test]
    fn operations_outside_the_widened_pair_still_reject_a_presentation_body() {
        let presentation = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:automatic-styles/><office:body><office:presentation/></office:body></office:document-content>"#
        )
        .into_bytes();
        let styles = converted_styles("");
        for operation in [
            RepairOperation::DeleteUnusedConvertedNamedStyles,
            RepairOperation::RenameConvertedNamedStyles,
            RepairOperation::DeleteDuplicateAutomaticStyleDefinitions {
                style_family: StyleFamily::TableCell,
            },
        ] {
            let verdict = measure_repair_metric(
                &operation,
                &presentation,
                &styles,
                &crate::package_update::ExtraParts::default(),
                &control(),
            );
            let error = match verdict {
                Ok(metric) => panic!(
                    "{} must retain its text-only source fence, but returned {metric}",
                    operation.name()
                ),
                Err(error) => error,
            };
            assert_eq!(
                error.diagnostic().code,
                "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED",
                "{}",
                operation.name()
            );
        }
    }

    /// Negative control: a legitimate text document **must still be accepted** -- otherwise the fence has over-narrowed.
    #[test]
    fn legitimate_text_document_still_accepted() {
        let doc = body("<text:p>x</text:p>");
        let styles = converted_styles("");
        for (label, op) in [
            ("converted_named", converted_op()),
            (
                "delete",
                RepairOperation::DeleteUnusedAutomaticStyles {
                    style_family: StyleFamily::Paragraph,
                },
            ),
        ] {
            let verdict = measure_repair_metric(
                &op,
                &doc,
                &styles,
                &crate::package_update::ExtraParts::default(),
                &control(),
            );
            assert!(
                verdict.is_ok(),
                "{label}: a legitimate text document must not be rejected: {verdict:?}"
            );
        }
    }

    /// `office:body` absent => reject. An existence check alone would pass
    /// this case (there is an `office:text` somewhere), but the structural
    /// position check correctly fails it.
    #[test]
    fn rejects_when_body_is_absent() {
        let no_body = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:automatic-styles><office:text/></office:automatic-styles></office:document-content>"#
        )
        .into_bytes();
        let styles = converted_styles("");
        let verdict = measure_repair_metric(
            &converted_op(),
            &no_body,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &control(),
        );
        assert!(verdict.is_err(), "must reject when office:body is absent");
    }

    #[test]
    fn postcondition_blocks_rewrite_of_undeclared_part() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let mut execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .unwrap();
        // Forged: additionally rewrites an undeclared part.
        execution
            .rewritten
            .push(("content.xml".to_owned(), content.clone()));
        let verdict = verify_repair_postconditions(
            &converted_op(),
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        );
        assert!(
            verdict.is_err(),
            "rewriting a part other than styles.xml must be blocked"
        );
    }

    /// "Nothing to do" must be a **termination signal**, not a postcondition
    /// violation.
    ///
    /// An earlier version added "at least one deletion" to the
    /// postcondition, so a genuine document where all 3 of 3 candidates were
    /// referenced got reported as `REPAIR_POSTCONDITION_FAILED` (an engine
    /// contract violation) -- turning "this document is already clean" into
    /// "the tool is broken". Whether the metric improved is decided by
    /// `G-2` after this function runs.
    #[test]
    fn postcondition_still_passes_when_all_are_referenced() {
        let styles = converted_styles("");
        let content = body(
            r#"<text:p text:style-name="WW8Num1"><text:span text:style-name="WW_TextBody" text:class-names="WW8Num2">x</text:span></text:p>"#,
        );
        let execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &converted_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(
            execution.metric.before, execution.metric.after,
            "nothing can be deleted"
        );
        let verdict = verify_repair_postconditions(
            &converted_op(),
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &execution,
            &control(),
        );
        assert!(
            verdict.is_ok(),
            "having nothing to do is not a postcondition violation: {verdict:?}"
        );
    }

    #[test]
    fn style_nested_inside_definition_subtree_is_not_a_sidebar_entry() {
        let styles = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:styles><text:list-style style:name="Outer"><style:style style:name="WW8Num9" style:family="paragraph"/></text:list-style></office:styles></office:document-styles>"#
        )
        .into_bytes();
        let content = body("<text:p>x</text:p>");
        let before = measure_repair_metric(
            &converted_op(),
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &control(),
        )
        .unwrap();
        assert_eq!(
            before, 0,
            "only direct children of office:styles are considered, not a recursive search"
        );
    }

    // ================================================================
    // Fixtures for the `G7` prototype. Each item below has both a
    // passing case and a failing case.
    // ================================================================

    fn rename_op() -> RepairOperation {
        RepairOperation::RenameConvertedNamedStyles
    }

    fn extra_with_undeclared(bytes: Vec<u8>) -> crate::package_update::ExtraParts {
        let mut extra = crate::package_update::ExtraParts::default();
        extra.undeclared.push(bytes);
        extra
    }

    /// `F1`: an entry that is not declared as XML, **fails to parse**, and
    /// whose bytes contain the target name.
    ///
    /// **Passing case**: `P2'` rejects it. **Failing case (the verdict must
    /// not flip with the budget)**: the same bytes nested 300 levels deep
    /// (which may or may not parse, depending on `max_xml_depth`) must still
    /// be rejected, because `P2'` evaluates the raw bytes before any parsing
    /// happens.
    #[test]
    fn prototype_f1_rejects_when_out_of_table_entry_contains_target_name_regardless_of_parse_outcome()
     {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);

        let unparseable = extra_with_undeclared(b"\x00\x01WW8Num1 not xml at all".to_vec());
        let verdict =
            execute_repair_operation(&content, &styles, &unparseable, &rename_op(), &control());
        assert!(
            verdict.is_err(),
            "F1 passing case: an out-of-table entry containing the target name must be rejected"
        );

        let mut deep = String::new();
        for _ in 0..300 {
            deep.push_str("<a>");
        }
        deep.push_str("WW8Num1");
        for _ in 0..300 {
            deep.push_str("</a>");
        }
        let nested = extra_with_undeclared(deep.into_bytes());
        let verdict =
            execute_repair_operation(&content, &styles, &nested, &rename_op(), &control());
        assert!(
            verdict.is_err(),
            "F1 failure case: the same bytes nested 300 levels deep must also be rejected — the final verdict must not flip depending on `max_xml_depth`"
        );

        let clean = extra_with_undeclared(b"nothing to see here".to_vec());
        let verdict = execute_repair_operation(&content, &styles, &clean, &rename_op(), &control());
        assert!(
            verdict.is_ok(),
            "an out-of-table entry that does not contain the target name must not cause the operation to be rejected"
        );
    }

    /// F2: the needle is **UTF-8** here. A non-UTF-8 encoding is a known,
    /// documented gap where this scan will not reject.
    #[test]
    fn prototype_f2_utf16_needle_in_out_of_table_entry_is_a_known_gap() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);

        let utf8 = extra_with_undeclared("WW8Num1".as_bytes().to_vec());
        assert!(
            execute_repair_operation(&content, &styles, &utf8, &rename_op(), &control()).is_err(),
            "F2 success case: a UTF-8 needle must be found"
        );

        let utf16: Vec<u8> = "WW8Num1"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(
            execute_repair_operation(
                &content,
                &styles,
                &extra_with_undeclared(utf16),
                &rename_op(),
                &control()
            )
            .is_ok(),
            "F2 failure case: a UTF-16 needle is not found — this is a documented gap in the scan's coverage, not a defect"
        );
    }

    /// F3: two declarations with the same name under the same
    /// `(QName, family)` are rejected by `P1`.
    #[test]
    fn prototype_f3_duplicate_declaration_rejected_by_p1() {
        let styles = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:styles><style:style style:name="WW8Num1" style:family="paragraph"/><style:style style:name="WW8Num1" style:family="paragraph"/></office:styles></office:document-styles>"#
        )
        .into_bytes();
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);
        let verdict = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &rename_op(),
            &control(),
        );
        assert!(
            verdict.is_err(),
            "F3: two declarations with the same name must be rejected by `P1`"
        );
    }

    /// F4: one paragraph-family declaration and one list-style declaration
    /// sharing the same name.
    ///
    /// **This scenario is actually unreachable for this operation** — `P1`
    /// rejects it first.
    #[test]
    fn prototype_f4_same_name_across_declaration_kinds_also_rejected_by_p1() {
        let styles = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:styles><style:style style:name="List_20_Paragraph" style:family="paragraph" style:display-name="List Paragraph"/><text:list-style style:name="List_20_Paragraph"/></office:styles></office:document-styles>"#
        )
        .into_bytes();
        let content = body(r#"<text:p text:style-name="List_20_Paragraph">x</text:p>"#);
        let verdict = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &rename_op(),
            &control(),
        );
        assert!(
            verdict.is_err(),
            "F4: the same name across declaration kinds must be rejected by `P1`"
        );
    }

    /// F5: a value containing whitespace on a single-value carrier is
    /// compared as a **whole value**, not tokenized.
    #[test]
    fn prototype_f5_single_valued_carrier_compares_whole_value_without_splitting() {
        let styles = converted_styles("");
        // `text:p@text:style-name` is a single-value carrier. With the
        // value `WW8Num1 x`, tokenizing would match the first token, but
        // whole-value comparison does not.
        let content = body(
            r#"<text:p text:style-name="WW8Num1 x">y</text:p><text:p text:style-name="WW8Num1">z</text:p>"#,
        );
        let execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &rename_op(),
            &control(),
        )
        .expect("F5: this input must not be rejected");
        let rewritten = execution
            .rewritten
            .iter()
            .find(|(name, _)| name == "content.xml")
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
            .expect("content.xml must be in the rewrite table");
        assert!(
            rewritten.contains(r#"text:style-name="WW8Num1 x""#),
            "F5: a value containing whitespace on a single-value carrier must not be partially rewritten, actual output: {rewritten}"
        );
    }

    /// F6: the postcondition fires when the new name does not come from the
    /// naming predicate.
    #[test]
    fn prototype_f6_wrong_name_assignment_triggers_postcondition() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);
        let extra = crate::package_update::ExtraParts::default();
        let mut execution =
            execute_repair_operation(&content, &styles, &extra, &rename_op(), &control())
                .expect("the success case must succeed");
        assert!(
            verify_repair_postconditions(
                &rename_op(),
                &content,
                &styles,
                &extra,
                &execution,
                &control()
            )
            .is_ok(),
            "F6 success case: an untampered output must pass the postcondition"
        );
        for (name, bytes) in &mut execution.rewritten {
            if name == "styles.xml" {
                let tampered = String::from_utf8_lossy(bytes).replace("ConvertedStyle", "Zz");
                *bytes = tampered.into_bytes();
            }
        }
        assert!(
            verify_repair_postconditions(
                &rename_op(),
                &content,
                &styles,
                &extra,
                &execution,
                &control()
            )
            .is_err(),
            "the postcondition must fire when the new name does not come from the naming predicate"
        );
    }

    /// Failure path: postcondition 1 (the rewrite table must not escape the declared set).
    #[test]
    fn prototype_postcondition1_red_path_rewrites_undeclared_part() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);
        let extra = crate::package_update::ExtraParts::default();
        let mut execution =
            execute_repair_operation(&content, &styles, &extra, &rename_op(), &control()).unwrap();
        execution
            .rewritten
            .push(("meta.xml".to_owned(), b"<x/>".to_vec()));
        assert!(
            verify_repair_postconditions(
                &rename_op(),
                &content,
                &styles,
                &extra,
                &execution,
                &control()
            )
            .is_err(),
            "postcondition 1: rewriting an undeclared part must be blocked"
        );
    }

    /// Failure path: postcondition 2 (the output must equal the tree recomputed from the input).
    #[test]
    fn prototype_postcondition2_red_path_output_tampered() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);
        let extra = crate::package_update::ExtraParts::default();
        let mut execution =
            execute_repair_operation(&content, &styles, &extra, &rename_op(), &control()).unwrap();
        for (name, bytes) in &mut execution.rewritten {
            if name == "content.xml" {
                bytes.extend_from_slice(b"<!-- tampered -->");
            }
        }
        assert!(
            verify_repair_postconditions(
                &rename_op(),
                &content,
                &styles,
                &extra,
                &execution,
                &control()
            )
            .is_err(),
            "postcondition 2: a tampered output must be blocked"
        );
    }

    /// Failure path: postcondition 3 (the response must carry the correct rename pairs).
    ///
    /// **This could not be exercised until `RepairExecution` gained a field
    /// to carry rename pairs.** This test exercises that failing case, showing
    /// that closing the gap actually works.
    #[test]
    fn prototype_postcondition3_red_path_response_rename_pair_dropped_or_wrong() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);
        let extra = crate::package_update::ExtraParts::default();
        let execution =
            execute_repair_operation(&content, &styles, &extra, &rename_op(), &control()).unwrap();
        assert!(
            !execution.renamed.is_empty(),
            "success case: the response must carry rename pairs"
        );
        assert!(
            verify_repair_postconditions(
                &rename_op(),
                &content,
                &styles,
                &extra,
                &execution,
                &control()
            )
            .is_ok(),
            "the success case must pass"
        );

        let mut stripped = execution.clone();
        stripped.renamed.clear();
        assert!(
            verify_repair_postconditions(
                &rename_op(),
                &content,
                &styles,
                &extra,
                &stripped,
                &control()
            )
            .is_err(),
            "postcondition 3, failure case 1: clearing the rename pairs must be blocked"
        );

        let mut wrong = execution.clone();
        wrong.renamed[0].new_name = "SomethingElse".to_owned();
        assert!(
            verify_repair_postconditions(
                &rename_op(),
                &content,
                &styles,
                &extra,
                &wrong,
                &control()
            )
            .is_err(),
            "postcondition 3, failure case 2: a rename pair whose new name does not match reality must be blocked"
        );

        let mut resited = execution.clone();
        resited.renamed[0].site = "styles.xml|bogus|paragraph|0".to_owned();
        assert!(
            verify_repair_postconditions(
                &rename_op(),
                &content,
                &styles,
                &extra,
                &resited,
                &control()
            )
            .is_err(),
            "postcondition 3, failure case 3: a wrong declaration-site key must be blocked"
        );
    }

    fn dedup_cell_op() -> RepairOperation {
        RepairOperation::DeleteDuplicateAutomaticStyleDefinitions {
            style_family: StyleFamily::TableCell,
        }
    }

    fn dedup_content(first: &str, second: Option<&str>) -> Vec<u8> {
        let second = second
            .map(|styles| format!("<office:automatic-styles>{styles}</office:automatic-styles>"))
            .unwrap_or_default();
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:table="{TABLE_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"><office:automatic-styles>{first}</office:automatic-styles>{second}<office:body><office:text><table:table table:name="T1"><table:table-row><table:table-cell table:style-name="A"><text:p>x</text:p></table:table-cell></table:table-row></table:table></office:text></office:body></office:document-content>"#
        )
        .into_bytes()
    }

    fn dedup_view() -> String {
        format!(
            "{}{}{}",
            cell_style("A", "0.1cm"),
            cell_style("B", "0.2cm"),
            cell_style("A", "0.1cm")
        )
    }

    fn dedup_error(content: &[u8]) -> Option<String> {
        dedup_error_with_styles(content, &minimal_styles())
    }

    fn dedup_error_with_styles(content: &[u8], styles: &[u8]) -> Option<String> {
        execute_repair_operation(
            content,
            styles,
            &crate::package_update::ExtraParts::default(),
            &dedup_cell_op(),
            &control(),
        )
        .err()
        .map(|error| error.diagnostic().code.clone())
    }

    #[test]
    fn duplicate_definition_keeps_the_first_copy_and_leaves_references_unchanged() {
        let content = dedup_content(&dedup_view(), None);
        let execution = execute_repair_operation(
            &content,
            &minimal_styles(),
            &crate::package_update::ExtraParts::default(),
            &dedup_cell_op(),
            &control(),
        )
        .expect("identical copies in the view are repairable");
        assert_eq!((execution.metric.before, execution.metric.after), (1, 0));
        assert_eq!(execution.declared_parts, ["content.xml"]);
        let output = std::str::from_utf8(&execution.rewritten[0].1).unwrap();
        assert_eq!(output.matches(r#"style:name="A""#).count(), 1);
        assert_eq!(output.matches(r#"style:name="B""#).count(), 1);
        assert!(
            output.find(r#"style:name="A""#) < output.find(r#"style:name="B""#),
            "the first A must survive before B: {output}"
        );
        assert_eq!(output.matches(r#"table:style-name="A""#).count(), 1);
    }

    #[test]
    fn duplicate_definition_refuses_divergent_copies() {
        let view = format!(
            "{}{}{}",
            cell_style("A", "0.1cm"),
            cell_style("B", "0.2cm"),
            cell_style("A", "0.9cm")
        );
        assert_eq!(
            dedup_error(&dedup_content(&view, None)).as_deref(),
            Some("REPAIR_DIVERGENT_DUPLICATE_STYLE_DEFINITION")
        );
    }

    #[test]
    fn duplicate_definition_refuses_same_name_outside_view() {
        assert_eq!(
            dedup_error(&dedup_content(
                &dedup_view(),
                Some(&cell_style("A", "0.1cm")),
            ))
            .as_deref(),
            Some("REPAIR_DUPLICATE_DEFINITION_OUTSIDE_VIEW")
        );
    }

    #[test]
    fn duplicate_definition_closure_scan_is_family_blind() {
        let foreign = r#"<style:style style:name="A" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>"#;
        assert_eq!(
            dedup_error(&dedup_content(&dedup_view(), Some(foreign))).as_deref(),
            Some("REPAIR_DUPLICATE_DEFINITION_OUTSIDE_VIEW")
        );
    }

    #[test]
    fn duplicate_definition_refuses_same_name_in_styles_part() {
        let styles = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"><office:automatic-styles>{}</office:automatic-styles><office:styles/></office:document-styles>"#,
            cell_style("A", "0.1cm")
        )
        .into_bytes();
        assert_eq!(
            dedup_error_with_styles(&dedup_content(&dedup_view(), None), &styles).as_deref(),
            Some("REPAIR_DUPLICATE_DEFINITION_OUTSIDE_VIEW")
        );
    }

    /// Deduplication shares convergence's name clauses, which read every named
    /// `style:style` in the first container whatever its family. Without them,
    /// removing a copy could change which definition a family-blind lookup of the
    /// name finds last. The `B` case collides on a name that is not duplicated at
    /// all: the refusal does not depend on the name being deduplicated.
    #[test]
    fn duplicate_definition_refuses_a_name_reused_across_families() {
        for colliding in ["A", "B"] {
            let view = format!(
                r#"{}<style:style style:name="{colliding}" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>"#,
                dedup_view()
            );
            assert_eq!(
                dedup_error(&dedup_content(&view, None)).as_deref(),
                Some("REPAIR_STYLE_NAME_FAMILY_COLLISION"),
                "a paragraph style named {colliding} in the first container must refuse the document"
            );
        }
    }

    #[test]
    fn duplicate_definition_refuses_an_automatic_style_without_a_name() {
        let view = format!(
            r#"{}<style:style style:family="table-cell"/>"#,
            dedup_view()
        );
        assert_eq!(
            dedup_error(&dedup_content(&view, None)).as_deref(),
            Some("REPAIR_STYLE_NAME_MISSING")
        );
    }

    /// The `styles.xml` half of the view-closure scan, like the `content.xml`
    /// half, does not filter by family.
    #[test]
    fn duplicate_definition_styles_part_scan_is_family_blind() {
        let foreign = r#"<style:style style:name="A" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>"#;
        assert_eq!(
            dedup_error_with_styles(
                &dedup_content(&dedup_view(), None),
                &styles_part_with(foreign)
            )
            .as_deref(),
            Some("REPAIR_DUPLICATE_DEFINITION_OUTSIDE_VIEW")
        );
    }

    fn dedup_op(style_family: StyleFamily) -> RepairOperation {
        RepairOperation::DeleteDuplicateAutomaticStyleDefinitions { style_family }
    }

    /// The code `operation` refuses `content` with, given `styles` as `styles.xml`.
    fn refusal(operation: &RepairOperation, content: &[u8], styles: &[u8]) -> Option<String> {
        execute_repair_operation(
            content,
            styles,
            &crate::package_update::ExtraParts::default(),
            operation,
            &control(),
        )
        .err()
        .map(|error| error.diagnostic().code.clone())
    }

    /// A `styles.xml` whose automatic styles are `automatic`.
    fn styles_part_with(automatic: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:table="{TABLE_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"><office:automatic-styles>{automatic}</office:automatic-styles><office:styles/></office:document-styles>"#
        )
        .into_bytes()
    }

    fn reserialized(content: &[u8]) -> String {
        let (xot, document) = parse(content, &control()).unwrap();
        String::from_utf8(serialize(&xot, document, &control()).unwrap()).unwrap()
    }

    /// Two columns for five cells: `C1` names a column repeated three times and
    /// `C2` one repeated twice.
    const DEDUP_COLUMNS: &str = concat!(
        r#"<table:table-column table:style-name="C1" table:number-columns-repeated="3"/>"#,
        r#"<table:table-column table:style-name="C2" table:number-columns-repeated="2"/>"#
    );

    /// `C1` is defined twice identically, with `C2` (identical apart from its
    /// name) between the copies. Deduplication keeps the first `C1`, removes the
    /// second, and changes nothing else; convergence refuses the source while
    /// `C1` is doubly defined and succeeds on the deduplicated output.
    #[test]
    fn duplicate_column_definition_is_removed_and_unblocks_convergence() {
        let source = column_table_content(
            &format!(
                "{}{}{}",
                column_style("C1", "2cm"),
                column_style("C2", "2cm"),
                column_style("C1", "2cm")
            ),
            DEDUP_COLUMNS,
        );
        let (deduplicated, outcome) = pipeline_step(&source, &dedup_op(StyleFamily::TableColumn));
        let metric = outcome.unwrap();
        assert_eq!((metric.before, metric.after), (1, 0));
        // Exactly the source without the second `C1`: the surviving copy is
        // the one before `C2`, and every column reference is unchanged.
        let expected = column_table_content(
            &format!("{}{}", column_style("C1", "2cm"), column_style("C2", "2cm")),
            DEDUP_COLUMNS,
        );
        assert_eq!(
            String::from_utf8(deduplicated.clone()).unwrap(),
            reserialized(&expected)
        );

        let (unchanged, outcome) = pipeline_step(&source, &converge_column_op());
        assert_eq!(
            outcome.unwrap_err().diagnostic().code,
            "REPAIR_DUPLICATE_STYLE_DEFINITION",
            "convergence refuses the source while C1 is doubly defined"
        );
        assert_eq!(unchanged, source);

        let (converged, outcome) = pipeline_step(&deduplicated, &converge_column_op());
        let metric = outcome.unwrap();
        assert_eq!(
            (metric.before, metric.after),
            (1, 0),
            "the repeated C2 column is one carrier"
        );
        let output = String::from_utf8(converged).unwrap();
        assert!(!output.contains(r#"table:style-name="C2""#));
        assert_eq!(output.matches(r#"table:style-name="C1""#).count(), 2);
    }

    #[test]
    fn duplicate_column_definition_refuses_divergent_copies_and_a_copy_in_styles_xml() {
        let operation = dedup_op(StyleFamily::TableColumn);
        let divergent = column_table_content(
            &format!(
                "{}{}{}",
                column_style("C1", "2cm"),
                column_style("C2", "2cm"),
                column_style("C1", "3cm")
            ),
            DEDUP_COLUMNS,
        );
        assert_eq!(
            refusal(&operation, &divergent, &minimal_styles()).as_deref(),
            Some("REPAIR_DIVERGENT_DUPLICATE_STYLE_DEFINITION")
        );
        let identical = column_table_content(
            &format!(
                "{}{}{}",
                column_style("C1", "2cm"),
                column_style("C2", "2cm"),
                column_style("C1", "2cm")
            ),
            DEDUP_COLUMNS,
        );
        assert_eq!(
            refusal(
                &operation,
                &identical,
                &styles_part_with(&column_style("C1", "2cm"))
            )
            .as_deref(),
            Some("REPAIR_DUPLICATE_DEFINITION_OUTSIDE_VIEW")
        );
    }

    /// The generator shape: each table is named after its automatic style, and
    /// `Table1` is defined twice identically with `Table2` (identical apart from
    /// its name) between the copies.
    #[test]
    fn duplicate_table_definition_is_removed_and_unblocks_convergence() {
        let body = |second: &str| {
            format!(
                "{}{}",
                named_table("Table1", "Table1"),
                named_table("Table2", second)
            )
        };
        let source = table_family_content(
            &format!(
                "{}{}{}",
                table_family_style("Table1", "10cm"),
                table_family_style("Table2", "10cm"),
                table_family_style("Table1", "10cm")
            ),
            &body("Table2"),
        );
        let (deduplicated, outcome) = pipeline_step(&source, &dedup_op(StyleFamily::Table));
        let metric = outcome.unwrap();
        assert_eq!((metric.before, metric.after), (1, 0));
        // Exactly the source without the second `Table1`.
        let styles = format!(
            "{}{}",
            table_family_style("Table1", "10cm"),
            table_family_style("Table2", "10cm")
        );
        assert_eq!(
            String::from_utf8(deduplicated.clone()).unwrap(),
            reserialized(&table_family_content(&styles, &body("Table2")))
        );

        let (unchanged, outcome) = pipeline_step(&source, &converge_table_op());
        assert_eq!(
            outcome.unwrap_err().diagnostic().code,
            "REPAIR_DUPLICATE_STYLE_DEFINITION",
            "convergence refuses the source while Table1 is doubly defined"
        );
        assert_eq!(unchanged, source);

        let (converged, outcome) = pipeline_step(&deduplicated, &converge_table_op());
        let metric = outcome.unwrap();
        assert_eq!((metric.before, metric.after), (1, 0));
        assert_eq!(
            String::from_utf8(converged).unwrap(),
            reserialized(&table_family_content(&styles, &body("Table1")))
        );
    }

    #[test]
    fn duplicate_table_definition_refuses_divergent_copies_and_a_copy_in_styles_xml() {
        let operation = dedup_op(StyleFamily::Table);
        let body = format!(
            "{}{}",
            named_table("Table1", "Table1"),
            named_table("Table2", "Table2")
        );
        let divergent = table_family_content(
            &format!(
                "{}{}{}",
                table_family_style("Table1", "10cm"),
                table_family_style("Table2", "10cm"),
                table_family_style("Table1", "12cm")
            ),
            &body,
        );
        assert_eq!(
            refusal(&operation, &divergent, &minimal_styles()).as_deref(),
            Some("REPAIR_DIVERGENT_DUPLICATE_STYLE_DEFINITION")
        );
        let identical = table_family_content(
            &format!(
                "{}{}{}",
                table_family_style("Table1", "10cm"),
                table_family_style("Table2", "10cm"),
                table_family_style("Table1", "10cm")
            ),
            &body,
        );
        assert_eq!(
            refusal(
                &operation,
                &identical,
                &styles_part_with(&table_family_style("Table1", "10cm"))
            )
            .as_deref(),
            Some("REPAIR_DUPLICATE_DEFINITION_OUTSIDE_VIEW")
        );
    }

    fn settings_source(inner: &str, root_extra: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-settings xmlns:office="{OFFICE_NAMESPACE}" xmlns:config="{CONFIG_NAMESPACE}" {root_extra}><office:settings>{inner}</office:settings></office:document-settings>"#
        )
        .into_bytes()
    }

    fn bind_originals(settings: &[u8]) -> OriginalXmlParts<'_> {
        OriginalXmlParts::new([
            ("content.xml", b"<c/>".as_slice()),
            ("styles.xml", b"<s/>".as_slice()),
            ("settings.xml", settings),
        ])
    }

    fn bind_execution(settings: &[u8]) -> RepairExecution {
        execute_repair_operation_with_parts(
            &bind_originals(settings),
            &crate::package_update::ExtraParts::default(),
            &RepairOperation::BindDocumentSettings,
            &control(),
        )
        .expect("settings source should be repairable")
    }

    fn verify_bind(settings: &[u8], execution: &RepairExecution) -> Result<()> {
        verify_repair_postconditions_with_parts(
            &RepairOperation::BindDocumentSettings,
            &bind_originals(settings),
            &crate::package_update::ExtraParts::default(),
            execution,
            &control(),
        )
    }

    #[test]
    fn document_settings_writes_the_closed_set_and_reports_two_to_zero() {
        let source = settings_source("", "");
        let execution = bind_execution(&source);
        assert_eq!((execution.metric.before, execution.metric.after), (2, 0));
        assert_eq!(execution.rewritten.len(), 1);
        assert_eq!(execution.rewritten[0].0, "settings.xml");
        verify_bind(&source, &execution).expect("engine output must satisfy its contract");

        let output = std::str::from_utf8(&execution.rewritten[0].1).unwrap();
        let first = output.find(WORD_COMPAT_ITEMS[0]).unwrap();
        let second = output.find(WORD_COMPAT_ITEMS[1]).unwrap();
        assert!(first < second, "the closed set has a specified order");
    }

    #[test]
    fn document_settings_refuses_an_existing_ooo_binding() {
        let source = settings_source("", &format!(r#"xmlns:ooo="{OOO_NAMESPACE}""#));
        let error = execute_repair_operation_with_parts(
            &bind_originals(&source),
            &crate::package_update::ExtraParts::default(),
            &RepairOperation::BindDocumentSettings,
            &control(),
        )
        .unwrap_err();
        assert_eq!(error.diagnostic().code, "REPAIR_PRECONDITION_UNSUPPORTED");
    }

    #[test]
    fn document_settings_refuses_any_existing_config_item() {
        let source = settings_source(
            r#"<config:config-item config:name="unrelated" config:type="string">keep</config:config-item>"#,
            "",
        );
        let error = execute_repair_operation_with_parts(
            &bind_originals(&source),
            &crate::package_update::ExtraParts::default(),
            &RepairOperation::BindDocumentSettings,
            &control(),
        )
        .unwrap_err();
        assert_eq!(error.diagnostic().code, "REPAIR_PRECONDITION_UNSUPPORTED");
    }

    #[test]
    fn document_settings_postcondition_rejects_binding_set_type_and_text_tampering() {
        let source = settings_source("", "");
        let execution = bind_execution(&source);
        let output = std::str::from_utf8(&execution.rewritten[0].1).unwrap();
        let third =
            r#"<config:config-item config:name="third" config:type="boolean">false</config:config-item>"#
                .to_owned();
        let cases = [
            output.replace(&format!(r#" xmlns:ooo="{OOO_NAMESPACE}""#), ""),
            output.replace(
                "</config:config-item-set>",
                &format!("{third}</config:config-item-set>"),
            ),
            output.replacen("config:type=\"boolean\"", "config:type=\"string\"", 1),
            output.replacen(
                ">false</config:config-item>",
                ">true</config:config-item>",
                1,
            ),
        ];
        for tampered in cases {
            let mut forged = execution.clone();
            forged.rewritten[0].1 = tampered.into_bytes();
            let error = verify_bind(&source, &forged).unwrap_err();
            assert_eq!(error.diagnostic().code, "REPAIR_POSTCONDITION_FAILED");
        }
    }

    #[test]
    fn document_settings_keeps_unrelated_existing_content() {
        let source = settings_source(
            r#"<office:script-data office:language="keep">payload</office:script-data>"#,
            "",
        );
        let execution = bind_execution(&source);
        let output = std::str::from_utf8(&execution.rewritten[0].1).unwrap();
        assert!(output.contains("office:script-data"));
        assert!(output.contains("payload"));
    }

    #[test]
    fn document_settings_uses_the_shared_xml_limits_and_names_the_part() {
        let attributes = (0..=crate::xml::MAX_XML_ATTRIBUTES_PER_ELEMENT)
            .map(|index| format!(" a{index}=\"x\""))
            .collect::<String>();
        let source = settings_source("", &attributes);
        let error = execute_repair_operation_with_parts(
            &bind_originals(&source),
            &crate::package_update::ExtraParts::default(),
            &RepairOperation::BindDocumentSettings,
            &control(),
        )
        .unwrap_err();
        assert_eq!(error.diagnostic().code, "XML_LIMIT_ATTRIBUTES");
        assert_eq!(error.diagnostic().part.as_deref(), Some("settings.xml"));
    }

    const GRID_METRICS_ON: &str = r#"<config:config-item config:name="MsWordCompGridMetrics" config:type="boolean">true</config:config-item>"#;
    const EXTERNAL_LEADING_ON: &str = r#"<config:config-item config:name="AddExternalLeading" config:type="boolean">true</config:config-item>"#;
    const UNRELATED_ITEM: &str = r#"<config:config-item config:name="PrinterName" config:type="string">keep</config:config-item>"#;

    /// A `settings.xml` shaped like LibreOffice's: `ooo` bound on the root, a
    /// view set, then the configuration set holding `items`.
    fn libreoffice_settings(items: &str) -> Vec<u8> {
        settings_source(
            &format!(
                r#"<config:config-item-set config:name="ooo:view-settings"><config:config-item config:name="ViewAreaTop" config:type="long">0</config:config-item></config:config-item-set><config:config-item-set config:name="ooo:configuration-settings">{items}</config:config-item-set>"#
            ),
            &format!(r#"xmlns:ooo="{OOO_NAMESPACE}""#),
        )
    }

    const LEADING: RepairOperation = RepairOperation::DisableExternalLeadingUnderWordGridMetrics;

    fn leading_execution(settings: &[u8]) -> Result<RepairExecution> {
        execute_repair_operation_with_parts(
            &bind_originals(settings),
            &crate::package_update::ExtraParts::default(),
            &LEADING,
            &control(),
        )
    }

    fn verify_leading(settings: &[u8], execution: &RepairExecution) -> Result<()> {
        verify_repair_postconditions_with_parts(
            &LEADING,
            &bind_originals(settings),
            &crate::package_update::ExtraParts::default(),
            execution,
            &control(),
        )
    }

    fn reserialized_settings(settings: &[u8]) -> String {
        let (xot, document) = parse_settings(settings, &control()).unwrap();
        crate::xml::serialize_tree_to_string(&xot, document).unwrap()
    }

    #[test]
    fn external_leading_is_turned_off_and_nothing_else_changes() {
        let source = libreoffice_settings(&format!(
            "{UNRELATED_ITEM}{GRID_METRICS_ON}{EXTERNAL_LEADING_ON}"
        ));
        let execution = leading_execution(&source).unwrap();
        assert_eq!((execution.metric.before, execution.metric.after), (1, 0));
        assert_eq!(execution.rewritten.len(), 1);
        assert_eq!(execution.rewritten[0].0, "settings.xml");
        verify_leading(&source, &execution).expect("engine output must satisfy its contract");

        // Independent of the operation's own item handling: the expected
        // output is the source with that one value edited as text.
        let expected = String::from_utf8(source.clone()).unwrap().replace(
            r#"config:name="AddExternalLeading" config:type="boolean">true<"#,
            r#"config:name="AddExternalLeading" config:type="boolean">false<"#,
        );
        assert_eq!(
            std::str::from_utf8(&execution.rewritten[0].1).unwrap(),
            reserialized_settings(expected.as_bytes())
        );
    }

    #[test]
    fn external_leading_is_written_when_the_item_is_missing() {
        let source = libreoffice_settings(&format!("{UNRELATED_ITEM}{GRID_METRICS_ON}"));
        let execution = leading_execution(&source).unwrap();
        assert_eq!((execution.metric.before, execution.metric.after), (1, 0));
        verify_leading(&source, &execution).expect("engine output must satisfy its contract");
        let expected = String::from_utf8(source.clone()).unwrap().replace(
            r#"</config:config-item-set></office:settings>"#,
            r#"<config:config-item config:name="AddExternalLeading" config:type="boolean">false</config:config-item></config:config-item-set></office:settings>"#,
        );
        assert_eq!(
            std::str::from_utf8(&execution.rewritten[0].1).unwrap(),
            reserialized_settings(expected.as_bytes())
        );
    }

    #[test]
    fn external_leading_has_nothing_to_repair_unless_the_flag_is_on_and_honoured() {
        let flag_off = GRID_METRICS_ON.replace(">true<", ">false<");
        let leading_off = EXTERNAL_LEADING_ON.replace(">true<", ">false<");
        let cases = [
            // The flag is absent or off.
            libreoffice_settings(&format!("{UNRELATED_ITEM}{EXTERNAL_LEADING_ON}")),
            libreoffice_settings(&format!("{flag_off}{EXTERNAL_LEADING_ON}")),
            // External leading is already off.
            libreoffice_settings(&format!("{GRID_METRICS_ON}{leading_off}")),
            // `ooo` is not bound, so LibreOffice ignores the whole set.
            settings_source(
                &format!(
                    r#"<config:config-item-set config:name="ooo:configuration-settings">{GRID_METRICS_ON}{EXTERNAL_LEADING_ON}</config:config-item-set>"#
                ),
                "",
            ),
            // `ooo` is bound to another namespace.
            settings_source(
                &format!(
                    r#"<config:config-item-set config:name="ooo:configuration-settings">{GRID_METRICS_ON}{EXTERNAL_LEADING_ON}</config:config-item-set>"#
                ),
                r#"xmlns:ooo="urn:example:not-openoffice""#,
            ),
            // The items sit in a set LibreOffice does not read as its
            // compatibility settings.
            settings_source(
                &format!(
                    r#"<config:config-item-set config:name="ooo:view-settings">{GRID_METRICS_ON}{EXTERNAL_LEADING_ON}</config:config-item-set>"#
                ),
                &format!(r#"xmlns:ooo="{OOO_NAMESPACE}""#),
            ),
            // A Word export: no settings at all.
            settings_source("", ""),
        ];
        for source in cases {
            let execution = leading_execution(&source).unwrap();
            assert_eq!(
                (execution.metric.before, execution.metric.after),
                (0, 0),
                "{}",
                String::from_utf8_lossy(&source)
            );
            verify_leading(&source, &execution).expect("an untouched source passes");
            assert_eq!(
                std::str::from_utf8(&execution.rewritten[0].1).unwrap(),
                reserialized_settings(&source)
            );
        }
    }

    #[test]
    fn external_leading_resolves_the_set_name_as_a_qname_in_scope() {
        let items = format!("{GRID_METRICS_ON}{EXTERNAL_LEADING_ON}");
        let cases = [
            // Bound on the set itself rather than on the root.
            settings_source(
                &format!(
                    r#"<config:config-item-set xmlns:ooo="{OOO_NAMESPACE}" config:name="ooo:configuration-settings">{items}</config:config-item-set>"#
                ),
                "",
            ),
            // Another prefix bound to the same namespace.
            settings_source(
                &format!(
                    r#"<config:config-item-set config:name="o:configuration-settings">{items}</config:config-item-set>"#
                ),
                &format!(r#"xmlns:o="{OOO_NAMESPACE}""#),
            ),
        ];
        for source in cases {
            let execution = leading_execution(&source).unwrap();
            assert_eq!((execution.metric.before, execution.metric.after), (1, 0));
            verify_leading(&source, &execution).unwrap();
        }
    }

    #[test]
    fn external_leading_refuses_items_it_would_have_to_interpret() {
        let second_set = format!(
            r#"<config:config-item-set config:name="ooo:configuration-settings">{GRID_METRICS_ON}</config:config-item-set>"#
        );
        let cases = [
            libreoffice_settings(&format!(
                "{GRID_METRICS_ON}{GRID_METRICS_ON}{EXTERNAL_LEADING_ON}"
            )),
            libreoffice_settings(&format!(
                "{GRID_METRICS_ON}{EXTERNAL_LEADING_ON}{EXTERNAL_LEADING_ON}"
            )),
            libreoffice_settings(&format!(
                "{}{EXTERNAL_LEADING_ON}",
                GRID_METRICS_ON.replace("boolean", "string")
            )),
            libreoffice_settings(&format!(
                "{GRID_METRICS_ON}{}",
                EXTERNAL_LEADING_ON.replace(">true<", ">1<")
            )),
            libreoffice_settings(&format!(
                "{GRID_METRICS_ON}{}",
                EXTERNAL_LEADING_ON.replace(">true<", "><config:x/>true<")
            )),
            settings_source(
                &format!(
                    r#"<config:config-item-set config:name="ooo:configuration-settings">{GRID_METRICS_ON}{EXTERNAL_LEADING_ON}</config:config-item-set>{second_set}"#
                ),
                &format!(r#"xmlns:ooo="{OOO_NAMESPACE}""#),
            ),
        ];
        for source in cases {
            let error = leading_execution(&source).unwrap_err();
            assert_eq!(
                error.diagnostic().code,
                "REPAIR_PRECONDITION_UNSUPPORTED",
                "{}",
                String::from_utf8_lossy(&source)
            );
            assert_eq!(error.diagnostic().part, None, "not a missing-part refusal");
        }
    }

    #[test]
    fn external_leading_postcondition_rejects_any_other_edit() {
        let source = libreoffice_settings(&format!(
            "{UNRELATED_ITEM}{GRID_METRICS_ON}{EXTERNAL_LEADING_ON}"
        ));
        let execution = leading_execution(&source).unwrap();
        let output = std::str::from_utf8(&execution.rewritten[0].1).unwrap();
        let cases = [
            // The item is left on.
            output.replace(
                r#""AddExternalLeading" config:type="boolean">false<"#,
                r#""AddExternalLeading" config:type="boolean">true<"#,
            ),
            // The flag is turned off with it.
            output.replace(
                r#""MsWordCompGridMetrics" config:type="boolean">true<"#,
                r#""MsWordCompGridMetrics" config:type="boolean">false<"#,
            ),
            // Another item is edited.
            output.replace(">keep<", ">changed<"),
            // An item is added.
            output.replace(
                "</config:config-item-set></office:settings>",
                r#"<config:config-item config:name="AddLeading" config:type="boolean">false</config:config-item></config:config-item-set></office:settings>"#,
            ),
            // The item's type changes.
            output.replace(
                r#""AddExternalLeading" config:type="boolean""#,
                r#""AddExternalLeading" config:type="string""#,
            ),
            // The set stops being honoured.
            output.replace(&format!(r#" xmlns:ooo="{OOO_NAMESPACE}""#), ""),
            // The view settings change.
            output.replace(">0<", ">1<"),
        ];
        for tampered in cases {
            assert_ne!(tampered, output, "each case must change the output");
            let mut forged = execution.clone();
            forged.rewritten[0].1 = tampered.into_bytes();
            let error = verify_leading(&source, &forged).unwrap_err();
            assert_eq!(error.diagnostic().code, "REPAIR_POSTCONDITION_FAILED");
        }

        let mut forged = execution.clone();
        forged.metric.before = 0;
        assert_eq!(
            verify_leading(&source, &forged)
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_POSTCONDITION_FAILED"
        );
        let mut forged = execution.clone();
        forged
            .rewritten
            .push(("styles.xml".to_owned(), b"<s/>".to_vec()));
        assert_eq!(
            verify_leading(&source, &forged)
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_POSTCONDITION_FAILED"
        );

        // A source with nothing to repair must come back unchanged.
        let settled = libreoffice_settings(&format!(
            "{GRID_METRICS_ON}{}",
            EXTERNAL_LEADING_ON.replace(">true<", ">false<")
        ));
        let execution = leading_execution(&settled).unwrap();
        let mut forged = execution.clone();
        forged.rewritten[0].1 = std::str::from_utf8(&execution.rewritten[0].1)
            .unwrap()
            .replace(
                r#""AddExternalLeading" config:type="boolean">false<"#,
                r#""AddExternalLeading" config:type="boolean">true<"#,
            )
            .into_bytes();
        assert_eq!(
            verify_leading(&settled, &forged)
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_POSTCONDITION_FAILED"
        );
    }

    fn grid_styles(properties: &str, surrounding: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:fo="{FO_NAMESPACE}"><office:automatic-styles><style:page-layout style:name="page"><style:page-layout-properties {properties}/>{surrounding}</style:page-layout></office:automatic-styles></office:document-styles>"#
        )
        .into_bytes()
    }

    fn candidate_grid(extra: &str, surrounding: &str) -> Vec<u8> {
        grid_styles(
            &format!(
                r#"style:layout-grid-mode="line" style:layout-grid-lines="36" fo:page-height="792pt" fo:margin-top="72pt" fo:margin-bottom="72pt" {extra}"#
            ),
            surrounding,
        )
    }

    fn grid_originals(styles: &[u8]) -> OriginalXmlParts<'_> {
        OriginalXmlParts::new([("content.xml", b"<c/>".as_slice()), ("styles.xml", styles)])
    }

    fn grid_execution(styles: &[u8]) -> RepairExecution {
        execute_repair_operation_with_parts(
            &grid_originals(styles),
            &crate::package_update::ExtraParts::default(),
            &RepairOperation::CompleteLayoutGrid,
            &control(),
        )
        .expect("grid source should be repairable")
    }

    fn verify_grid(styles: &[u8], execution: &RepairExecution) -> Result<()> {
        verify_repair_postconditions_with_parts(
            &RepairOperation::CompleteLayoutGrid,
            &grid_originals(styles),
            &crate::package_update::ExtraParts::default(),
            execution,
            &control(),
        )
    }

    fn grid_attribute(output: &[u8], local: &str) -> String {
        let (xot, document) = parse(output, &control()).unwrap();
        let node = xot
            .descendants(document)
            .find(|node| is_element(&xot, *node, STYLE_NAMESPACE, "page-layout-properties"))
            .unwrap();
        attribute(&xot, node, STYLE_NAMESPACE, local)
            .unwrap()
            .to_owned()
    }

    #[test]
    fn layout_grid_writes_exactly_the_two_heights_and_reports_one_to_zero() {
        let source = candidate_grid("", "");
        let execution = grid_execution(&source);
        assert_eq!((execution.metric.before, execution.metric.after), (1, 0));
        assert_eq!(execution.rewritten.len(), 1);
        assert_eq!(execution.rewritten[0].0, "styles.xml");
        assert_eq!(
            grid_attribute(&execution.rewritten[0].1, "layout-grid-base-height"),
            "18.00pt"
        );
        assert_eq!(
            grid_attribute(&execution.rewritten[0].1, "layout-grid-ruby-height"),
            "0pt"
        );
        verify_grid(&source, &execution).expect("engine output must satisfy its contract");
    }

    #[test]
    fn layout_grid_subtracts_header_and_footer_minimum_heights() {
        let source = candidate_grid(
            "",
            r#"<style:header-style><style:header-footer-properties fo:min-height="12pt"/></style:header-style><style:footer-style><style:header-footer-properties fo:min-height="6pt"/></style:footer-style>"#,
        );
        let execution = grid_execution(&source);
        assert_eq!(
            grid_attribute(&execution.rewritten[0].1, "layout-grid-base-height"),
            "17.50pt"
        );
    }

    #[test]
    fn layout_grid_clamps_negative_minimum_height_to_zero() {
        let source = candidate_grid(
            "",
            r#"<style:header-style><style:header-footer-properties fo:min-height="-40pt"/></style:header-style>"#,
        );
        let execution = grid_execution(&source);
        assert_eq!(
            grid_attribute(&execution.rewritten[0].1, "layout-grid-base-height"),
            "18.00pt"
        );
        verify_grid(&source, &execution).expect("the checker uses the same specified clamp");
    }

    #[test]
    fn layout_grid_skips_existing_heights_modes_and_non_positive_line_counts() {
        let cases = [
            r#"style:layout-grid-mode="line" style:layout-grid-lines="36" fo:page-height="792pt" style:layout-grid-base-height="1pt""#,
            r#"style:layout-grid-mode="line" style:layout-grid-lines="36" fo:page-height="792pt" style:layout-grid-ruby-height="1pt""#,
            r#"style:layout-grid-mode="none" style:layout-grid-lines="36" fo:page-height="792pt""#,
            r#"style:layout-grid-mode="line" style:layout-grid-lines="0" fo:page-height="792pt""#,
            r#"style:layout-grid-mode="both" style:layout-grid-lines="-2" fo:page-height="792pt""#,
        ];
        for properties in cases {
            let styles = grid_styles(properties, "");
            assert_eq!(measure_layout_grid(&styles, &control()).unwrap(), 0);
        }
    }

    #[test]
    fn layout_grid_refuses_missing_unparsable_and_non_positive_arithmetic() {
        let cases = [
            (
                r#"style:layout-grid-mode="line" style:layout-grid-lines="2""#,
                "style:page-layout-properties@fo:page-height",
            ),
            (
                r#"style:layout-grid-mode="line" style:layout-grid-lines="2" fo:page-height="1e9pt""#,
                "style:page-layout-properties@fo:page-height",
            ),
            (
                r#"style:layout-grid-mode="line" style:layout-grid-lines="2" fo:page-height="10pt" fo:margin-top="6pt" fo:margin-bottom="4pt""#,
                "style:page-layout-properties@style:layout-grid-base-height",
            ),
        ];
        for (properties, detail) in cases {
            let styles = grid_styles(properties, "");
            let error = execute_repair_operation_with_parts(
                &grid_originals(&styles),
                &crate::package_update::ExtraParts::default(),
                &RepairOperation::CompleteLayoutGrid,
                &control(),
            )
            .unwrap_err();
            assert_eq!(error.diagnostic().code, "REPAIR_PRECONDITION_UNSUPPORTED");
            assert_eq!(error.diagnostic().detail.as_deref(), Some(detail));
        }
    }

    #[test]
    fn layout_grid_keeps_every_grid_mode_unchanged() {
        let source = format!(
            r#"<?xml version="1.0"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:fo="{FO_NAMESPACE}"><style:page-layout><style:page-layout-properties style:layout-grid-mode="line" style:layout-grid-lines="2" fo:page-height="20pt"/><style:page-layout-properties style:layout-grid-mode="none"/></style:page-layout></office:document-styles>"#
        )
        .into_bytes();
        let execution = grid_execution(&source);
        let modes = |bytes: &[u8]| {
            let (xot, document) = parse(bytes, &control()).unwrap();
            xot.descendants(document)
                .filter_map(|node| {
                    attribute(&xot, node, STYLE_NAMESPACE, "layout-grid-mode").map(str::to_owned)
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(modes(&source), modes(&execution.rewritten[0].1));
        verify_grid(&source, &execution).unwrap();
    }

    #[test]
    fn layout_grid_accepts_exactly_the_five_length_units() {
        let cases = [
            ("72pt", 72.0),
            ("6pc", 72.0),
            ("1in", 72.0),
            ("2.54cm", 72.0),
            ("25.4mm", 72.0),
        ];
        for (value, expected) in cases {
            assert!((length_in_points(value).unwrap() - expected).abs() < 1e-9);
        }
        for rejected in ["72px", "1e9pt", "infpt", "NaNpt", "1.pt", " 1pt"] {
            assert_eq!(length_in_points(rejected), None, "{rejected}");
        }
        let overflowing_conversion = format!("{}in", "9".repeat(307));
        assert_eq!(length_in_points(&overflowing_conversion), None);
    }

    #[test]
    fn layout_grid_postcondition_rejects_value_location_mode_and_metric_tampering() {
        let source = format!(
            r#"<?xml version="1.0"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:fo="{FO_NAMESPACE}"><style:page-layout><style:page-layout-properties style:layout-grid-mode="line" style:layout-grid-lines="2" fo:page-height="20pt"/><style:page-layout-properties style:layout-grid-mode="none"/></style:page-layout></office:document-styles>"#
        )
        .into_bytes();
        let execution = grid_execution(&source);
        let output = std::str::from_utf8(&execution.rewritten[0].1).unwrap();
        let tamperings = [
            output.replacen("layout-grid-base-height=\"10.00pt\"", "layout-grid-base-height=\"9.99pt\"", 1),
            output.replacen("layout-grid-ruby-height=\"0pt\"", "layout-grid-ruby-height=\"1pt\"", 1),
            output.replacen(
                "style:layout-grid-mode=\"none\"",
                "style:layout-grid-mode=\"none\" style:layout-grid-base-height=\"1pt\" style:layout-grid-ruby-height=\"0pt\"",
                1,
            ),
        ];
        for tampered in tamperings {
            let mut forged = execution.clone();
            forged.rewritten[0].1 = tampered.into_bytes();
            assert!(verify_grid(&source, &forged).is_err());
        }

        let mut mode_change = execution.clone();
        mode_change.rewritten[0].1 = output
            .replacen(
                "style:layout-grid-mode=\"none\"",
                "style:layout-grid-mode=\"both\"",
                1,
            )
            .into_bytes();
        assert_eq!(
            verify_grid(&source, &mode_change)
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_POSTCONDITION_GRID_MODE_MODIFIED"
        );

        let mut bad_metric = execution;
        bad_metric.metric.after = 1;
        assert_eq!(
            verify_grid(&source, &bad_metric)
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_POSTCONDITION_FAILED"
        );
    }
}
