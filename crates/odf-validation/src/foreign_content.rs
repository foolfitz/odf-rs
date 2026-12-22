//! Foreign-content filtering for extended conformance.
//!
//! ODF has defined **two** conformance classes since 1.2, and the latter
//! explicitly allows foreign (non-ODF-namespace) elements and attributes.
//! `extended-odf` conformance is determined by asking: "with foreign
//! content removed, does the rest validate against the same locked
//! schema?"
//!
//! **Filtering only happens on an in-memory copy used for the
//! validation path** — no part is ever rewritten as a side effect of
//! validation.
//!
//! The filtering rules are ported item-by-item from a reference
//! implementation (`ForeignContentFilter.java`). **The namespace set of
//! [`filter_foreign_content`] is deliberately different from the reference
//! implementation**: this file derives its namespace list from the locked
//! schema, so it does not treat `anim:` / `math:` — which the schema
//! itself defines — as foreign. The conformance report, which has to agree
//! with that implementation, uses [`filter_as_odf_toolkit`] instead.

use std::collections::BTreeSet;

use odf_relaxng::OdfVersion;
use xot::{Node, Xot};

use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::limits::ExecutionControl;
use crate::validation_diagnostic::FilteredForeign;

const OFFICE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const TEXT_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";
const DRAW_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0";
const DR3D_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:dr3d:1.0";
const PRESENTATION_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:presentation:1.0";
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";

/// Namespaces belonging to the ODF document vocabulary.
///
/// Derived from `schemas/odf/<version>/*.rng`: every namespace nameable
/// by its `xmlns:*` declarations and `name="prefix:local"` attributes,
/// **plus** `xml` (permanently bound by the XML specification, so it
/// never appears as an `xmlns:` declaration), **minus** the RelaxNG
/// grammar's own `http://relaxng.org/ns/structure/1.0` (that is the
/// grammar's language, not part of the document vocabulary).
///
/// Completeness is asserted by
/// [`namespace_list_matches_schema_lock_versions_bidirectionally`] via
/// dynamic enumeration of the locked schema versions.
const ODF_NAMESPACES: &[&str] = &[
    "http://purl.org/dc/elements/1.1/",
    "http://www.w3.org/1998/Math/MathML",
    "http://www.w3.org/1999/xhtml",
    "http://www.w3.org/1999/xlink",
    "http://www.w3.org/2002/xforms",
    "http://www.w3.org/2003/g/data-view#",
    XML_NAMESPACE,
    "urn:oasis:names:tc:opendocument:xmlns:animation:1.0",
    "urn:oasis:names:tc:opendocument:xmlns:chart:1.0",
    "urn:oasis:names:tc:opendocument:xmlns:config:1.0",
    "urn:oasis:names:tc:opendocument:xmlns:database:1.0",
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
];

/// Elements the ODF specification defines as "not containing character
/// data" — entering one of these **resets** the paragraph-ancestor flag,
/// so foreign elements beneath it default to dropping their content.
fn resets_paragraph_ancestor(namespace: &str, local: &str) -> bool {
    match namespace {
        TEXT_NAMESPACE => matches!(
            local,
            "s" | "tab"
                | "line-break"
                | "soft-page-break"
                | "bookmark"
                | "bookmark-start"
                | "bookmark-end"
                | "reference-mark"
                | "reference-mark-start"
                | "reference-mark-end"
                | "note"
                | "change"
                | "change-start"
                | "change-end"
                | "toc-mark"
                | "toc-mark-start"
                | "toc-mark-end"
                | "alphabetical-index-mark"
                | "alphabetical-index-mark-start"
                | "alphabetical-index-mark-end"
                | "user-index-mark"
                | "user-index-mark-start"
                | "user-index-mark-end"
        ),
        OFFICE_NAMESPACE => matches!(local, "annotation" | "annotation-end"),
        DRAW_NAMESPACE => matches!(
            local,
            "a" | "rect"
                | "line"
                | "polyline"
                | "polygon"
                | "regular-polygon"
                | "path"
                | "circle"
                | "g"
                | "page-thumbnail"
                | "frame"
                | "measure"
                | "caption"
                | "connector"
                | "control"
                | "custom-shape"
        ),
        DR3D_NAMESPACE => local == "scene",
        PRESENTATION_NAMESPACE => matches!(local, "header" | "footer" | "date-time"),
        _ => false,
    }
}

#[must_use]
pub fn is_odf_namespace(namespace: &str) -> bool {
    // An unprefixed attribute has an empty-string namespace — it belongs
    // to whatever element it's on, so it is never foreign.
    namespace.is_empty() || ODF_NAMESPACES.contains(&namespace)
}

/// The namespaces the ODF Toolkit validator's filter knows in every
/// version. Not among them, although the schemas define them:
/// `animation` and MathML.
const TOOLKIT_NAMESPACES: &[&str] = &[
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
];

/// The namespaces it knows from ODF 1.2.
const TOOLKIT_NAMESPACES_1_2: &[&str] = &[
    "http://www.w3.org/1999/xhtml",
    "http://www.w3.org/2003/g/data-view#",
    XML_NAMESPACE,
    "urn:oasis:names:tc:opendocument:xmlns:database:1.0",
];

/// What counts as foreign, and what happens to the content of a foreign
/// element that does not say.
#[derive(Clone, Copy)]
enum Rules {
    /// The schemas' own vocabulary, as the module documentation describes.
    Schemas,
    /// The ODF Toolkit validator's, for a document of this version. A name
    /// in no namespace is foreign.
    Toolkit(OdfVersion),
}

impl Rules {
    fn knows(self, namespace: &str) -> bool {
        match self {
            Self::Schemas => is_odf_namespace(namespace),
            Self::Toolkit(version) => {
                TOOLKIT_NAMESPACES.contains(&namespace)
                    || (version >= OdfVersion::V1_2 && TOOLKIT_NAMESPACES_1_2.contains(&namespace))
            }
        }
    }

    /// Whether the content of a foreign element without
    /// `office:process-content` is kept.
    fn keeps_content(self, paragraph_ancestor: bool) -> bool {
        match self {
            Self::Toolkit(version) if version < OdfVersion::V1_2 => true,
            _ => paragraph_ancestor,
        }
    }
}

fn element_name(xot: &Xot, node: Node) -> Option<(String, String)> {
    xot.element(node).map(|element| {
        let (local, namespace) = xot.name_ns_str(element.name());
        (namespace.to_owned(), local.to_owned())
    })
}

/// The disposition decided for a foreign element.
struct ForeignElement {
    node: Node,
    /// Whether the content is kept and hoisted up into the parent at the
    /// original position.
    keep_content: bool,
}

/// **Two phases**: decide read-only first, then apply.
///
/// Mutating the tree while walking it is unsafe: `xot`'s `insert_before`
/// / `remove` **merge adjacent text nodes** and free one of them, which
/// invalidates previously collected sibling node ids (accessing one
/// panics with `Try to access a freed node`). Decisions depend only on
/// ancestor relationships, and those relationships are unaffected by
/// these mutations, so splitting into phases is safe; only text nodes
/// are ever freed, and the decision list holds only elements.
struct Filter<'a> {
    rules: Rules,
    control: &'a ExecutionControl,
    elements: u64,
    attributes: u64,
    namespaces: BTreeSet<String>,
    foreign: Vec<ForeignElement>,
    strip: Vec<Node>,
}

impl Filter<'_> {
    /// Phase one (read-only): walk the tree and collect decisions.
    /// `paragraph_ancestor` is inherited from the parent.
    fn decide(&mut self, xot: &Xot, parent: Node, paragraph_ancestor: bool) -> Result<()> {
        self.control.check()?;
        for child in xot.children(parent) {
            let Some((namespace, local)) = element_name(xot, child) else {
                continue; // text / comment / PI: keep as-is
            };
            if self.rules.knows(&namespace) {
                if xot.attributes(child).iter().any(|(name, _)| {
                    let (_, attribute_namespace) = xot.name_ns_str(name);
                    !self.rules.knows(attribute_namespace)
                }) {
                    self.strip.push(child);
                }
                let mut flag = paragraph_ancestor;
                if namespace == TEXT_NAMESPACE && (local == "p" || local == "h") {
                    flag = true;
                } else if resets_paragraph_ancestor(&namespace, &local) {
                    flag = false;
                }
                self.decide(xot, child, flag)?;
                continue;
            }

            self.elements += 1;
            self.namespaces.insert(namespace);
            let keep_content = match attribute(xot, child, OFFICE_NAMESPACE, "process-content") {
                Some("true") => true,
                Some(_) => false,
                None => self.rules.keeps_content(paragraph_ancestor),
            };
            if keep_content {
                // A foreign element does **not** push onto the
                // paragraph-ancestor stack (it will not be emitted), so
                // the same flag carries through unchanged.
                self.decide(xot, child, paragraph_ancestor)?;
            }
            // When content is dropped, do not recurse into it — nothing
            // inside a dropped subtree is counted or reported.
            self.foreign.push(ForeignElement {
                node: child,
                keep_content,
            });
        }
        Ok(())
    }

    /// Phase two: apply. Foreign elements are processed **in reverse
    /// order**.
    fn apply(&mut self, xot: &mut Xot) -> Result<()> {
        for node in std::mem::take(&mut self.strip) {
            self.strip_foreign_attributes(xot, node);
        }
        // Left on, every removed element copies the text on both sides of it
        // into one node, which is quadratic. Neighbouring text nodes
        // serialize to the same bytes as one node.
        xot.set_text_consolidation(false);
        for entry in std::mem::take(&mut self.foreign).into_iter().rev() {
            self.control.check()?;
            if entry.keep_content {
                // Each iteration removes one child, so this loop is
                // guaranteed to terminate.
                while let Some(child) = xot.first_child(entry.node) {
                    xot.detach(child)
                        .map_err(|_| filter_error("XML_SERIALIZE_FAILED"))?;
                    xot.insert_before(entry.node, child)
                        .map_err(|_| filter_error("XML_SERIALIZE_FAILED"))?;
                }
            }
            xot.remove(entry.node)
                .map_err(|_| filter_error("XML_SERIALIZE_FAILED"))?;
        }
        Ok(())
    }

    fn strip_foreign_attributes(&mut self, xot: &mut Xot, node: Node) {
        let foreign: Vec<_> = xot
            .attributes(node)
            .iter()
            .filter_map(|(name, _)| {
                let (_, namespace) = xot.name_ns_str(name);
                (!self.rules.knows(namespace)).then(|| (name, namespace.to_owned()))
            })
            .collect();
        for (name, namespace) in foreign {
            self.attributes += 1;
            self.namespaces.insert(namespace);
            xot.remove_attribute(node, name);
        }
    }
}

fn attribute<'a>(xot: &'a Xot, node: Node, namespace: &str, local: &str) -> Option<&'a str> {
    xot.attributes(node).iter().find_map(|(name, value)| {
        let (actual_local, actual_namespace) = xot.name_ns_str(name);
        (actual_local == local && actual_namespace == namespace).then_some(value.as_str())
    })
}

fn filter_error(code: &str) -> PackageError {
    PackageError::new(Diagnostic::error(code))
}

/// The result of filtering.
pub struct Filtered {
    /// The filtered XML. **`None` means nothing was filtered** — in
    /// that case callers must keep using the original string, and must
    /// not substitute the result of a serialize round-trip.
    pub xml: Option<String>,
    pub counts: FilteredForeign,
}

/// Filters foreign content out of an XML document.
///
/// **Returns `xml: None` when there is no foreign content**, so that
/// `extended-odf` and `strict-odf` verdicts agree exactly for such
/// documents — a serialize round-trip can never itself become a source
/// of verdict divergence.
pub fn filter_foreign_content(xml: &str, control: &ExecutionControl) -> Result<Filtered> {
    filter_with(xml, Rules::Schemas, control)
}

/// [`filter_foreign_content`] as the ODF Toolkit validator filters a
/// document of `version`:
///
/// - animations, MathML and names in no namespace are foreign, and before
///   ODF 1.2 also `xml:*`, XHTML, GRDDL and database names;
/// - before ODF 1.2 the content of a foreign element is kept unless
///   `office:process-content` says otherwise.
pub fn filter_as_odf_toolkit(
    xml: &str,
    version: OdfVersion,
    control: &ExecutionControl,
) -> Result<Filtered> {
    filter_with(xml, Rules::Toolkit(version), control)
}

fn filter_with(xml: &str, rules: Rules, control: &ExecutionControl) -> Result<Filtered> {
    let mut xot = Xot::new();
    let document = xot
        .parse(xml)
        .map_err(|_| filter_error("XML_TREE_PARSE_FAILED"))?;

    let mut filter = Filter {
        rules,
        control,
        elements: 0,
        attributes: 0,
        namespaces: BTreeSet::new(),
        foreign: Vec::new(),
        strip: Vec::new(),
    };

    // The document element itself is never removed. So decisions start
    // **inside** the root, and the root's own foreign attributes are
    // handled separately.
    let Some(root) = xot.document_element(document).ok() else {
        return Err(filter_error("XML_TREE_PARSE_FAILED"));
    };
    let root_is_paragraph = element_name(&xot, root).is_some_and(|(namespace, local)| {
        namespace == TEXT_NAMESPACE && (local == "p" || local == "h")
    });
    if xot.attributes(root).iter().any(|(name, _)| {
        let (_, namespace) = xot.name_ns_str(name);
        !rules.knows(namespace)
    }) {
        filter.strip.push(root);
    }
    filter.decide(&xot, root, root_is_paragraph)?;
    filter.apply(&mut xot)?;

    let counts = FilteredForeign {
        elements: filter.elements,
        attributes: filter.attributes,
        namespaces: filter.namespaces.into_iter().collect(),
    };
    if counts.is_empty() {
        return Ok(Filtered { xml: None, counts });
    }
    control.check()?;
    let output = crate::xml::serialize_tree_to_string(&xot, document)
        .map_err(|_| filter_error("XML_SERIALIZE_FAILED"))?;
    Ok(Filtered {
        xml: Some(output),
        counts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use odf_relaxng::{OdfVersion, SchemaCatalog, SchemaRole};
    use std::path::Path;

    fn control() -> ExecutionControl {
        ExecutionControl::new(std::time::Duration::from_secs(30))
    }

    fn filter(xml: &str) -> Filtered {
        filter_foreign_content(xml, &control()).expect("filtering must succeed")
    }

    const HEADER: &str = concat!(
        r#"<?xml version="1.0" encoding="UTF-8"?>"#,
        r#"<office:document-content"#,
        r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
        r#" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#,
        r#" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0""#,
        r#" xmlns:loext="urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0""#,
        r#">"#,
    );

    #[test]
    fn a_cancel_stops_the_second_phase() {
        let mut xot = Xot::new();
        let document = xot
            .parse(&format!(
                "{HEADER}<text:p>a<loext:x/>b</text:p></office:document-content>"
            ))
            .unwrap();
        let root = xot.document_element(document).unwrap();
        let control = control();
        let mut filter = Filter {
            rules: Rules::Schemas,
            control: &control,
            elements: 0,
            attributes: 0,
            namespaces: BTreeSet::new(),
            foreign: Vec::new(),
            strip: Vec::new(),
        };
        filter.decide(&xot, root, false).unwrap();
        control
            .cancellation_handle()
            .store(true, std::sync::atomic::Ordering::Release);
        let error = filter.apply(&mut xot).unwrap_err();
        assert_eq!(error.diagnostic().code, "CANCELLED");
    }

    /// Text split by many foreign elements: 20 seconds and more when each
    /// removal copied the text on both sides of it.
    #[test]
    fn text_split_by_many_foreign_elements_is_filtered_in_linear_time() {
        let cell = "<loext:x/>xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
        let xml = format!(
            "{HEADER}<text:p>{}</text:p></office:document-content>",
            cell.repeat(150_000)
        );
        let started = std::time::Instant::now();
        let filtered = filter(&xml).xml.unwrap();
        assert!(started.elapsed().as_secs() < 15, "{:?}", started.elapsed());
        assert!(filtered.contains(&format!("<text:p>{}</text:p>", "x".repeat(32 * 150_000))));
    }

    /// Extracts the content between `<text:p>…</text:p>`.
    ///
    /// Does not do a whole-string substring search — `office:body`
    /// itself contains a `b`, and that kind of assertion would pass or
    /// fail for unrelated reasons.
    fn paragraph_text(xml: &str) -> String {
        let start = xml.find("<text:p>").expect("must contain a paragraph") + "<text:p>".len();
        let end = xml[start..]
            .find("</text:p>")
            .expect("paragraph must have a closing tag");
        xml[start..start + end].to_owned()
    }

    fn document(body: &str) -> String {
        format!(
            "{HEADER}<office:body><office:text>{body}</office:text></office:body></office:document-content>"
        )
    }

    /// **When nothing is filtered, the document is not re-serialized.**
    ///
    /// This makes "documents without foreign content get identical
    /// verdicts under both profiles" a property guaranteed by
    /// construction, rather than a coincidence that would need separate
    /// verification.
    #[test]
    fn does_not_reserialize_when_nothing_is_filtered() {
        let xml = document("<text:p>plain</text:p>");
        let filtered = filter(&xml);
        assert!(
            filtered.xml.is_none(),
            "nothing was filtered, so no new string should be produced"
        );
        assert!(filtered.counts.is_empty());
    }

    /// Foreign **attributes** are removed and counted; the element
    /// itself is kept.
    #[test]
    fn foreign_attributes_are_removed_and_counted() {
        let xml = document(r#"<text:p loext:marker-style-name="M1">x</text:p>"#);
        let filtered = filter(&xml);
        let output = filtered.xml.expect("something must have been filtered");
        assert!(!output.contains("marker-style-name"), "{output}");
        assert_eq!(
            paragraph_text(&output),
            "x",
            "the element and its content must both be unaffected"
        );
        assert_eq!(filtered.counts.attributes, 1);
        assert_eq!(filtered.counts.elements, 0);
        assert_eq!(
            filtered.counts.namespaces,
            vec!["urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0".to_owned()]
        );
    }

    /// **An attribute the ODF schema decides is never stripped**, even on
    /// an element that also carries a foreign one.
    ///
    /// This is the unit-level witness for the property the negative-padding
    /// fixture pair checks end to end: if stripping were ever widened to
    /// ODF-namespace attributes, a schema violation carried by one of them
    /// would silently start passing under `extended-odf`. A structural
    /// fixture cannot fail that way, so it has to be pinned here.
    #[test]
    fn schema_decided_attributes_survive_on_an_element_with_a_foreign_attribute() {
        let xml = concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<office:document-content"#,
            r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
            r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
            r#" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0""#,
            r#" xmlns:loext="urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0""#,
            r#"><office:automatic-styles>"#,
            r#"<style:style style:name="gr1" style:family="graphic">"#,
            r#"<style:graphic-properties fo:padding-top="-0.004cm" loext:opacity="1"/>"#,
            r#"</style:style></office:automatic-styles></office:document-content>"#,
        );
        let filtered = filter(xml);
        let output = filtered
            .xml
            .expect("the foreign attribute must have been filtered");
        assert!(!output.contains("loext:opacity"), "{output}");
        assert!(
            output.contains(r#"fo:padding-top="-0.004cm""#),
            "an attribute the schema decides must reach the validator unchanged, \
             including an invalid value: {output}"
        );
        assert_eq!(
            filtered.counts.attributes, 1,
            "only the foreign attribute is filtered and counted"
        );
        assert_eq!(filtered.counts.elements, 0);
    }

    /// A foreign element **under a paragraph ancestor** has its content
    /// hoisted and kept.
    #[test]
    fn foreign_element_content_is_hoisted_under_paragraph_ancestor() {
        let xml = document("<text:p>a<loext:wrap>b</loext:wrap>c</text:p>");
        let output = filter(&xml).xml.expect("something must have been filtered");
        assert!(!output.contains("loext:wrap"), "{output}");
        assert_eq!(
            paragraph_text(&output),
            "abc",
            "content must be hoisted and kept"
        );
    }

    /// **Without a paragraph ancestor**, a foreign element's entire
    /// content subtree is dropped.
    #[test]
    fn foreign_element_content_is_dropped_outside_paragraph_context() {
        let xml = document("<loext:block><text:p>gone</text:p></loext:block>");
        let output = filter(&xml).xml.expect("something must have been filtered");
        assert!(!output.contains("loext:block"), "{output}");
        assert!(
            !output.contains("gone"),
            "content should be dropped without a paragraph ancestor: {output}"
        );
    }

    /// `office:process-content` overrides the paragraph-ancestor
    /// default, **in both directions**.
    #[test]
    fn process_content_attribute_overrides_default() {
        // true: content is kept even without a paragraph ancestor
        let keep = document(
            r#"<loext:block office:process-content="true"><text:p>kept</text:p></loext:block>"#,
        );
        let output = filter(&keep)
            .xml
            .expect("something must have been filtered");
        assert!(!output.contains("loext:block"), "{output}");
        assert_eq!(
            paragraph_text(&output),
            "kept",
            "\"true\" keeps content even without a paragraph ancestor"
        );

        // false: content is dropped even with a paragraph ancestor
        let drop =
            document(r#"<text:p>a<loext:w office:process-content="false">b</loext:w>c</text:p>"#);
        let output = filter(&drop)
            .xml
            .expect("something must have been filtered");
        assert_eq!(
            paragraph_text(&output),
            "ac",
            "\"false\" must override a paragraph ancestor"
        );
    }

    /// Elements like `text:note`, which do not contain character data,
    /// **reset** the paragraph-ancestor flag, so foreign elements
    /// beneath them go back to "drop content".
    #[test]
    fn elements_without_character_data_reset_paragraph_ancestor() {
        let xml = document("<text:p>a<text:note><loext:w>dropped</loext:w></text:note>b</text:p>");
        let output = filter(&xml).xml.expect("something must have been filtered");
        assert!(!output.contains("dropped"), "{output}");
        // The note itself is kept (it isn't foreign); only the foreign
        // element inside it disappears along with its content. The
        // paragraph text before and after the note is unaffected.
        assert_eq!(paragraph_text(&output), "a<text:note/>b");
    }

    /// Nothing inside a dropped subtree is **counted**.
    #[test]
    fn dropped_subtree_contents_are_not_counted() {
        let xml = document(
            r#"<loext:outer><loext:inner other:x="1" xmlns:other="urn:example:other"/></loext:outer>"#,
        );
        let filtered = filter(&xml);
        assert_eq!(
            filtered.counts.elements, 1,
            "only the outermost one is counted"
        );
        assert_eq!(
            filtered.counts.attributes, 0,
            "foreign attributes inside the subtree are not counted"
        );
        assert_eq!(filtered.counts.namespaces.len(), 1);
    }

    /// `math:` / `anim:` are defined by the ODF schema itself, and are
    /// **not** treated as foreign. This is a deliberate, known
    /// divergence from the reference implementation.
    #[test]
    fn schema_defined_math_and_anim_are_not_foreign() {
        assert!(is_odf_namespace("http://www.w3.org/1998/Math/MathML"));
        assert!(is_odf_namespace(
            "urn:oasis:names:tc:opendocument:xmlns:animation:1.0"
        ));
        assert!(
            is_odf_namespace(XML_NAMESPACE),
            "xml:id / xml:lang must be preserved"
        );
        assert!(!is_odf_namespace(
            "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0"
        ));
        // The RelaxNG grammar's own namespaces (structure, and
        // DTD-compatibility annotations) are not part of the document
        // vocabulary.
        assert!(!is_odf_namespace("http://relaxng.org/ns/structure/1.0"));
        assert!(!is_odf_namespace(
            "http://relaxng.org/ns/compatibility/annotations/1.0"
        ));
    }

    /// The namespace list is **a function of the locked schema assets**,
    /// not a hand-maintained opinion.
    ///
    /// Dynamically enumerates the locked document schemas and
    /// cross-checks them against the runtime list in both directions.
    #[test]
    fn namespace_list_matches_schema_lock_versions_bidirectionally() {
        // The accepted set is derived from the enum, not hand-written.
        fn parse_version(value: &str) -> Option<OdfVersion> {
            OdfVersion::WITH_SCHEMAS
                .iter()
                .copied()
                .find(|version| version.as_str() == value)
        }
        // The RelaxNG grammar's own namespaces (structure +
        // DTD-compatibility annotations) are not part of the ODF
        // document vocabulary; excluded by class on the schema side,
        // since the ODF 1.1 schema declares the annotations namespace.
        const RELAXNG_GRAMMAR_NAMESPACES: [&str; 2] = [
            "http://relaxng.org/ns/structure/1.0",
            "http://relaxng.org/ns/compatibility/annotations/1.0",
        ];

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let catalog = SchemaCatalog::load_from_repository_root(&root).unwrap();
        let lock: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.join("schemas/schema-lock.json")).unwrap())
                .unwrap();
        let mut versions = BTreeSet::new();
        let mut declared_by_any_version = BTreeSet::new();

        for asset in lock["assets"].as_array().unwrap() {
            if asset["role"] != "document" {
                continue;
            }
            let version_text = asset["odfVersion"].as_str().unwrap();
            let version = parse_version(version_text).unwrap_or_else(|| {
                panic!("schema lock lists an unsupported version: {version_text}")
            });
            assert!(
                versions.insert(version),
                "duplicate document schema version"
            );
            let identity = catalog.asset(version, SchemaRole::Document).unwrap();
            assert_eq!(
                identity.local_path,
                Path::new(asset["localPath"].as_str().unwrap())
            );
            let (_, text) = catalog
                .read_verified_asset(version, SchemaRole::Document)
                .unwrap();

            let mut declared: std::collections::BTreeMap<String, String> = Default::default();
            let mut rest = text.as_str();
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

            for (prefix, namespace) in &declared {
                if RELAXNG_GRAMMAR_NAMESPACES.contains(&namespace.as_str()) {
                    continue;
                }
                assert!(
                    ODF_NAMESPACES.contains(&namespace.as_str()),
                    "the ODF {version_text} schema declares `{prefix}` = {namespace}, but \
                     ODF_NAMESPACES does not have it -- this must be kept in sync when the \
                     schema lock changes"
                );
                declared_by_any_version.insert(namespace.to_owned());
            }
        }
        assert!(
            !versions.is_empty(),
            "schema lock must contain at least one document schema"
        );

        // `xml` is permanently bound by the XML specification and never
        // appears as an `xmlns:` declaration, so it is only excluded on
        // the constant side here; it must still remain in
        // ODF_NAMESPACES, which is pinned by the adjacent behavior test.
        let expected_from_schema: BTreeSet<String> = ODF_NAMESPACES
            .iter()
            .copied()
            .filter(|namespace| *namespace != XML_NAMESPACE)
            .map(str::to_owned)
            .collect();
        assert_eq!(
            declared_by_any_version, expected_from_schema,
            "ODF_NAMESPACES (excluding the permanently-bound xml) must equal exactly the \
             union of document-vocabulary namespaces declared by all locked document \
             schemas (excluding the RelaxNG grammar's own namespaces)"
        );
    }
}
