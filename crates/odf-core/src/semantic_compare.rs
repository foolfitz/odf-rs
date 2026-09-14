use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::limits::ExecutionControl;
use crate::xml::{DRAW_NAMESPACE, ReplaceTextCase, TEXT_NAMESPACE, preflight_xml};
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::{PrefixDeclaration, ResolveResult};
use quick_xml::reader::NsReader;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticDiffReport {
    pub equivalent_except_expected_delta: bool,
    pub expected_deltas: u64,
    pub unexpected_deltas: u64,
    pub elements_before: u64,
    pub elements_after: u64,
    pub alien_nodes_before: u64,
    pub alien_nodes_after: u64,
    pub alien_attributes_before: u64,
    pub alien_attributes_after: u64,
    pub comments_before: u64,
    pub comments_after: u64,
    pub processing_instructions_before: u64,
    pub processing_instructions_after: u64,
    pub qname_values_before: u64,
    pub qname_values_after: u64,
    pub lexical_diffs: Vec<LexicalDifference>,
    pub unclassified_diff_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LexicalDifference {
    pub code: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ExpandedName {
    namespace: String,
    local: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemanticAttribute {
    name: ExpandedName,
    value: String,
    resolved_qname: Option<ExpandedName>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemanticElement {
    name: ExpandedName,
    attributes: Vec<SemanticAttribute>,
    namespace_uris: Vec<String>,
    bindings: BTreeMap<String, String>,
    children: Vec<SemanticNode>,
    raw_name: String,
    raw_attribute_names: Vec<String>,
    raw_start: String,
    empty_form: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SemanticNode {
    Element(SemanticElement),
    Text(String),
    Comment(String),
    ProcessingInstruction { target: String, data: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Snapshot {
    children: Vec<SemanticNode>,
    declaration: Option<String>,
    cdata_count: u64,
    counts: SemanticCounts,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct SemanticCounts {
    elements: u64,
    alien_nodes: u64,
    alien_attributes: u64,
    comments: u64,
    processing_instructions: u64,
    qname_values: u64,
}

#[derive(Default)]
struct CompareState {
    expected_deltas: u64,
    lexical: BTreeMap<&'static str, u64>,
}

pub fn compare_xml_semantics(
    original: &[u8],
    output: &[u8],
    expected_case: Option<&ReplaceTextCase>,
    control: &ExecutionControl,
) -> Result<SemanticDiffReport> {
    let before = snapshot(original, control)?;
    let after = snapshot(output, control)?;
    let mut state = CompareState::default();

    compare_node_lists(
        &before.children,
        &after.children,
        expected_case,
        None,
        None,
        false,
        false,
        &mut state,
    )?;

    if let Some(case) = expected_case {
        if state.expected_deltas != 1 {
            return Err(semantic_error());
        }
        if case.expected_matches != 1 {
            return Err(semantic_error());
        }
    } else if state.expected_deltas != 0 {
        return Err(semantic_error());
    }

    if before.declaration != after.declaration {
        add_lexical(&mut state, "XML_DECLARATION", 1);
    }
    if before.cdata_count != after.cdata_count {
        add_lexical(
            &mut state,
            "CDATA_TO_TEXT",
            before.cdata_count.abs_diff(after.cdata_count),
        );
    }

    let mut unclassified_diff_count = 0;
    if original != output && state.lexical.is_empty() && expected_case.is_none() {
        unclassified_diff_count = 1;
    }
    if unclassified_diff_count != 0 {
        return Err(PackageError::new(
            Diagnostic::error("UNCLASSIFIED_DIFF").part("content.xml"),
        ));
    }

    Ok(SemanticDiffReport {
        equivalent_except_expected_delta: true,
        expected_deltas: state.expected_deltas,
        unexpected_deltas: 0,
        elements_before: before.counts.elements,
        elements_after: after.counts.elements,
        alien_nodes_before: before.counts.alien_nodes,
        alien_nodes_after: after.counts.alien_nodes,
        alien_attributes_before: before.counts.alien_attributes,
        alien_attributes_after: after.counts.alien_attributes,
        comments_before: before.counts.comments,
        comments_after: after.counts.comments,
        processing_instructions_before: before.counts.processing_instructions,
        processing_instructions_after: after.counts.processing_instructions,
        qname_values_before: before.counts.qname_values,
        qname_values_after: after.counts.qname_values,
        lexical_diffs: state
            .lexical
            .into_iter()
            .map(|(code, count)| LexicalDifference {
                code: code.to_owned(),
                count,
            })
            .collect(),
        unclassified_diff_count,
    })
}

fn snapshot(xml: &[u8], control: &ExecutionControl) -> Result<Snapshot> {
    preflight_xml(xml, control)?;
    let input = std::str::from_utf8(xml).map_err(|_| xml_error("XML_ENCODING_UNSUPPORTED"))?;
    let mut reader = NsReader::from_str(input);
    reader.config_mut().check_end_names = true;
    reader.config_mut().allow_unmatched_ends = false;

    let mut root = Vec::new();
    let mut stack: Vec<SemanticElement> = Vec::new();
    let mut declaration = None;
    let mut cdata_count = 0_u64;

    loop {
        control.check()?;
        let event = reader
            .read_event()
            .map_err(|_| xml_error("XML_COMPARATOR_PARSE_FAILED"))?;
        match event {
            Event::Decl(value) => {
                declaration = Some(
                    std::str::from_utf8(value.as_ref())
                        .map_err(|_| xml_error("XML_COMPARATOR_PARSE_FAILED"))?
                        .to_owned(),
                );
            }
            Event::Start(start) => stack.push(element_from_start(&reader, &start, false)?),
            Event::Empty(start) => {
                let element = element_from_start(&reader, &start, true)?;
                append_node(&mut root, &mut stack, SemanticNode::Element(element));
            }
            Event::End(_) => {
                let element = stack
                    .pop()
                    .ok_or_else(|| xml_error("XML_COMPARATOR_PARSE_FAILED"))?;
                append_node(&mut root, &mut stack, SemanticNode::Element(element));
            }
            Event::Text(text) => {
                let value = text
                    .xml10_content()
                    .map_err(|_| xml_error("XML_COMPARATOR_PARSE_FAILED"))?
                    .into_owned();
                if stack.is_empty() && value.chars().all(char::is_whitespace) {
                    continue;
                }
                append_text(&mut root, &mut stack, value);
            }
            Event::CData(text) => {
                cdata_count += 1;
                let value = text
                    .xml10_content()
                    .map_err(|_| xml_error("XML_COMPARATOR_PARSE_FAILED"))?
                    .into_owned();
                append_text(&mut root, &mut stack, value);
            }
            Event::GeneralRef(reference) => {
                let value = if let Some(character) = reference
                    .resolve_char_ref()
                    .map_err(|_| xml_error("XML_COMPARATOR_PARSE_FAILED"))?
                {
                    character.to_string()
                } else {
                    let name = reference
                        .decode()
                        .map_err(|_| xml_error("XML_COMPARATOR_PARSE_FAILED"))?;
                    quick_xml::escape::resolve_predefined_entity(&name)
                        .ok_or_else(|| xml_error("XML_EXTERNAL_INPUT_FORBIDDEN"))?
                        .to_owned()
                };
                append_text(&mut root, &mut stack, value);
            }
            Event::Comment(comment) => {
                let value = comment
                    .xml10_content()
                    .map_err(|_| xml_error("XML_COMPARATOR_PARSE_FAILED"))?
                    .into_owned();
                append_node(&mut root, &mut stack, SemanticNode::Comment(value));
            }
            Event::PI(pi) => {
                let target = std::str::from_utf8(pi.target())
                    .map_err(|_| xml_error("XML_COMPARATOR_PARSE_FAILED"))?
                    .to_owned();
                let data = std::str::from_utf8(pi.content())
                    .map_err(|_| xml_error("XML_COMPARATOR_PARSE_FAILED"))?
                    .trim_start()
                    .to_owned();
                append_node(
                    &mut root,
                    &mut stack,
                    SemanticNode::ProcessingInstruction { target, data },
                );
            }
            Event::DocType(_) => return Err(xml_error("XML_DTD_FORBIDDEN")),
            Event::Eof => break,
        }
    }
    if !stack.is_empty() {
        return Err(xml_error("XML_COMPARATOR_PARSE_FAILED"));
    }
    let mut counts = SemanticCounts::default();
    count_nodes(&root, &mut counts);
    Ok(Snapshot {
        children: root,
        declaration,
        cdata_count,
        counts,
    })
}

fn element_from_start(
    reader: &NsReader<&[u8]>,
    start: &BytesStart<'_>,
    empty_form: bool,
) -> Result<SemanticElement> {
    let (namespace, local) = reader.resolver().resolve_element(start.name());
    let name = expanded_name(namespace, local.as_ref())?;
    let mut bindings = BTreeMap::new();
    for (prefix, namespace) in reader.resolver().bindings() {
        let prefix = match prefix {
            PrefixDeclaration::Default => String::new(),
            PrefixDeclaration::Named(value) => decode(value)?,
        };
        bindings.insert(prefix, decode(namespace.as_ref())?);
    }

    let mut attributes = Vec::new();
    let mut raw_attribute_names = Vec::new();
    for attribute in start.attributes() {
        let attribute = attribute.map_err(|_| xml_error("XML_COMPARATOR_PARSE_FAILED"))?;
        raw_attribute_names.push(decode(attribute.key.as_ref())?);
        if attribute.key.as_namespace_binding().is_some() {
            continue;
        }
        let (namespace, local) = reader.resolver().resolve_attribute(attribute.key);
        let name = expanded_name(namespace, local.as_ref())?;
        let value = attribute
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|_| xml_error("XML_COMPARATOR_PARSE_FAILED"))?
            .into_owned();
        let resolved_qname = resolve_qname(&value, &bindings);
        attributes.push(SemanticAttribute {
            name,
            value,
            resolved_qname,
        });
    }
    attributes.sort_by(|left, right| left.name.cmp(&right.name));

    let mut namespace_uris: BTreeSet<_> = bindings.values().cloned().collect();
    if !name.namespace.is_empty() {
        namespace_uris.insert(name.namespace.clone());
    }
    for attribute in &attributes {
        if !attribute.name.namespace.is_empty() {
            namespace_uris.insert(attribute.name.namespace.clone());
        }
    }

    Ok(SemanticElement {
        name,
        attributes,
        namespace_uris: namespace_uris.into_iter().collect(),
        bindings,
        children: Vec::new(),
        raw_name: decode(start.name().as_ref())?,
        raw_attribute_names,
        raw_start: decode(start.as_ref())?,
        empty_form,
    })
}

fn expanded_name(namespace: ResolveResult<'_>, local: &[u8]) -> Result<ExpandedName> {
    let namespace = match namespace {
        ResolveResult::Unbound => String::new(),
        ResolveResult::Bound(value) => decode(value.as_ref())?,
        ResolveResult::Unknown(_) => return Err(xml_error("XML_UNBOUND_PREFIX")),
    };
    Ok(ExpandedName {
        namespace,
        local: decode(local)?,
    })
}

fn append_node(root: &mut Vec<SemanticNode>, stack: &mut [SemanticElement], node: SemanticNode) {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(node);
    } else {
        root.push(node);
    }
}

fn append_text(root: &mut Vec<SemanticNode>, stack: &mut [SemanticElement], value: String) {
    let target = if let Some(parent) = stack.last_mut() {
        &mut parent.children
    } else {
        root
    };
    if let Some(SemanticNode::Text(previous)) = target.last_mut() {
        previous.push_str(&value);
    } else {
        target.push(SemanticNode::Text(value));
    }
}

#[allow(clippy::too_many_arguments)]
fn compare_node_lists(
    before: &[SemanticNode],
    after: &[SemanticNode],
    expected_case: Option<&ReplaceTextCase>,
    before_parent: Option<&SemanticElement>,
    after_parent: Option<&SemanticElement>,
    before_in_named_frame: bool,
    after_in_named_frame: bool,
    state: &mut CompareState,
) -> Result<()> {
    if before.len() != after.len() {
        return Err(semantic_error());
    }
    for (left, right) in before.iter().zip(after) {
        compare_node(
            left,
            right,
            expected_case,
            before_parent,
            after_parent,
            before_in_named_frame,
            after_in_named_frame,
            state,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compare_node(
    before: &SemanticNode,
    after: &SemanticNode,
    expected_case: Option<&ReplaceTextCase>,
    before_parent: Option<&SemanticElement>,
    after_parent: Option<&SemanticElement>,
    before_in_named_frame: bool,
    after_in_named_frame: bool,
    state: &mut CompareState,
) -> Result<()> {
    match (before, after) {
        (SemanticNode::Element(left), SemanticNode::Element(right)) => compare_elements(
            left,
            right,
            expected_case,
            before_in_named_frame,
            after_in_named_frame,
            state,
        ),
        (SemanticNode::Text(left), SemanticNode::Text(right)) => {
            if left == right {
                return Ok(());
            }
            let (Some(left_parent), Some(right_parent)) = (before_parent, after_parent) else {
                return Err(semantic_error());
            };
            if let Some(case) = expected_case
                && is_target_block(left_parent, case, before_in_named_frame)
                && is_target_block(right_parent, case, after_in_named_frame)
                && sha256(left.as_bytes()) == case.before_text_sha256
                && sha256(right.as_bytes()) == case.after_text_sha256
            {
                state.expected_deltas += 1;
                return Ok(());
            }
            if let (Some(left_qname), Some(right_qname)) = (
                resolve_qname(left, &left_parent.bindings),
                resolve_qname(right, &right_parent.bindings),
            ) && left_qname == right_qname
            {
                add_lexical(state, "PREFIX_RENAME", 1);
                return Ok(());
            }
            Err(semantic_error())
        }
        (SemanticNode::Comment(left), SemanticNode::Comment(right)) if left == right => Ok(()),
        (
            SemanticNode::ProcessingInstruction {
                target: left_target,
                data: left_data,
            },
            SemanticNode::ProcessingInstruction {
                target: right_target,
                data: right_data,
            },
        ) if left_target == right_target && left_data == right_data => Ok(()),
        _ => Err(semantic_error()),
    }
}

fn compare_elements(
    before: &SemanticElement,
    after: &SemanticElement,
    expected_case: Option<&ReplaceTextCase>,
    before_in_named_frame: bool,
    after_in_named_frame: bool,
    state: &mut CompareState,
) -> Result<()> {
    if before.name != after.name
        || before.namespace_uris != after.namespace_uris
        || before.attributes.len() != after.attributes.len()
    {
        return Err(semantic_error());
    }
    for (left, right) in before.attributes.iter().zip(&after.attributes) {
        if left.name != right.name {
            return Err(semantic_error());
        }
        match (&left.resolved_qname, &right.resolved_qname) {
            (Some(left_qname), Some(right_qname)) if left_qname == right_qname => {
                if left.value != right.value {
                    add_lexical(state, "PREFIX_RENAME", 1);
                }
            }
            (None, None) if left.value == right.value => {}
            _ => return Err(semantic_error()),
        }
    }

    if before.raw_name != after.raw_name {
        add_lexical(state, "PREFIX_RENAME", 1);
    }
    if before.raw_attribute_names != after.raw_attribute_names {
        add_lexical(state, "ATTRIBUTE_ORDER", 1);
    }
    if before.empty_form != after.empty_form {
        add_lexical(state, "SELF_CLOSING_FORM", 1);
    }
    if before.raw_start != after.raw_start
        && before.raw_name == after.raw_name
        && before.raw_attribute_names == after.raw_attribute_names
    {
        add_lexical(state, "QUOTE_STYLE", 1);
    }

    let before_in_named_frame = before_in_named_frame
        || expected_case.is_some_and(|case| is_named_target_frame(before, case));
    let after_in_named_frame = after_in_named_frame
        || expected_case.is_some_and(|case| is_named_target_frame(after, case));
    compare_node_lists(
        &before.children,
        &after.children,
        expected_case,
        Some(before),
        Some(after),
        before_in_named_frame,
        after_in_named_frame,
        state,
    )
}

fn is_target_block(
    element: &SemanticElement,
    case: &ReplaceTextCase,
    in_named_frame: bool,
) -> bool {
    if element.name.namespace != TEXT_NAMESPACE || !matches!(element.name.local.as_str(), "p" | "h")
    {
        return false;
    }
    if case.anchor.kind == "named-frame" {
        return in_named_frame;
    }
    if case.anchor.kind != "bookmark" {
        return false;
    }
    element.children.iter().any(|child| {
        let SemanticNode::Element(anchor) = child else {
            return false;
        };
        anchor.name.namespace == TEXT_NAMESPACE
            && anchor.name.local == "bookmark"
            && anchor.attributes.iter().any(|attribute| {
                attribute.name.namespace == TEXT_NAMESPACE
                    && attribute.name.local == "name"
                    && attribute.value == case.anchor.name
            })
    })
}

fn is_named_target_frame(element: &SemanticElement, case: &ReplaceTextCase) -> bool {
    case.anchor.kind == "named-frame"
        && element.name.namespace == DRAW_NAMESPACE
        && element.name.local == "frame"
        && element.attributes.iter().any(|attribute| {
            attribute.name.namespace == DRAW_NAMESPACE
                && attribute.name.local == "name"
                && attribute.value == case.anchor.name
        })
}

fn resolve_qname(value: &str, bindings: &BTreeMap<String, String>) -> Option<ExpandedName> {
    if value.trim() != value {
        return None;
    }
    let (prefix, local) = value.split_once(':')?;
    if !is_ncname(prefix) || !is_ncname(local) {
        return None;
    }
    let namespace = bindings.get(prefix)?.clone();
    Some(ExpandedName {
        namespace,
        local: local.to_owned(),
    })
}

fn is_ncname(value: &str) -> bool {
    let mut characters = value.chars();
    let Some(first) = characters.next() else {
        return false;
    };
    if !(first == '_' || first.is_alphabetic()) {
        return false;
    }
    characters.all(|character| {
        character == '_' || character == '-' || character == '.' || character.is_alphanumeric()
    })
}

fn count_nodes(nodes: &[SemanticNode], counts: &mut SemanticCounts) {
    for node in nodes {
        match node {
            SemanticNode::Element(element) => {
                counts.elements += 1;
                if is_alien_namespace(&element.name.namespace) {
                    counts.alien_nodes += 1;
                }
                for attribute in &element.attributes {
                    if is_alien_namespace(&attribute.name.namespace) {
                        counts.alien_attributes += 1;
                    }
                    if attribute.resolved_qname.is_some() {
                        counts.qname_values += 1;
                    }
                }
                for child in &element.children {
                    if let SemanticNode::Text(value) = child
                        && resolve_qname(value, &element.bindings).is_some()
                    {
                        counts.qname_values += 1;
                    }
                }
                count_nodes(&element.children, counts);
            }
            SemanticNode::Comment(_) => counts.comments += 1,
            SemanticNode::ProcessingInstruction { .. } => counts.processing_instructions += 1,
            SemanticNode::Text(_) => {}
        }
    }
}

fn is_alien_namespace(namespace: &str) -> bool {
    namespace.starts_with("urn:oxodf:phase2:")
}

fn add_lexical(state: &mut CompareState, code: &'static str, count: u64) {
    *state.lexical.entry(code).or_default() += count;
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn decode(bytes: &[u8]) -> Result<String> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| xml_error("XML_COMPARATOR_PARSE_FAILED"))
}

fn semantic_error() -> PackageError {
    xml_error("UNEXPECTED_SEMANTIC_DELTA")
}

fn xml_error(code: &str) -> PackageError {
    PackageError::new(Diagnostic::error(code).part("content.xml"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::{TextAnchor, replace_bookmark_text, serialize_xml_tree};
    use std::fs;
    use std::io::Read;
    use std::path::PathBuf;
    use zip::ZipArchive;

    const ALIEN: &str = r#"<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:a="urn:oxodf:phase2:alien:outer"><!--keep--><?keep data?><office:body><office:text><a:foreign a:qname="a:item"><text:p><text:bookmark text:name="p2-target"/>原文</text:p><a:shadow xmlns:a="urn:oxodf:phase2:alien:inner">a:value</a:shadow><![CDATA[  保留  ]]></a:foreign></office:text></office:body></office:document-content>"#;

    fn case() -> ReplaceTextCase {
        ReplaceTextCase {
            source: "source.odt".to_owned(),
            output: "output.odt".to_owned(),
            part: "content.xml".to_owned(),
            anchor: TextAnchor {
                kind: "bookmark".to_owned(),
                name: "p2-target".to_owned(),
            },
            expected_matches: 1,
            before_text_sha256: sha256("原文".as_bytes()),
            replacement_text: "新文".to_owned(),
            after_text_sha256: sha256("新文".as_bytes()),
        }
    }

    fn named_frame_case() -> ReplaceTextCase {
        ReplaceTextCase {
            source: "source.odp".to_owned(),
            output: "output.odp".to_owned(),
            part: "content.xml".to_owned(),
            anchor: TextAnchor {
                kind: "named-frame".to_owned(),
                name: "P0SecondFrame".to_owned(),
            },
            expected_matches: 1,
            before_text_sha256: sha256("第二張投影片".as_bytes()),
            replacement_text: "Phase 2 已修改".to_owned(),
            after_text_sha256: sha256("Phase 2 已修改".as_bytes()),
        }
    }

    #[test]
    fn only_expected_target_delta_passes() {
        let mutation =
            replace_bookmark_text(ALIEN.as_bytes(), &case(), &ExecutionControl::default()).unwrap();
        let report = compare_xml_semantics(
            ALIEN.as_bytes(),
            &mutation.bytes,
            Some(&case()),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert!(report.equivalent_except_expected_delta);
        assert_eq!(report.expected_deltas, 1);
        assert_eq!(report.unexpected_deltas, 0);
        assert_eq!(report.alien_nodes_before, report.alien_nodes_after);
        assert_eq!(
            report.alien_attributes_before,
            report.alien_attributes_after
        );
        assert_eq!(report.comments_before, 1);
        assert_eq!(report.processing_instructions_before, 1);
        assert_eq!(report.qname_values_before, report.qname_values_after);
        assert_eq!(report.unclassified_diff_count, 0);
    }

    #[test]
    fn named_frame_only_allows_target_text_delta() {
        let before = format!(
            r#"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:draw="{DRAW_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:body><office:presentation><draw:frame draw:name="P0SecondFrame"><draw:text-box><text:p>第二張投影片</text:p></draw:text-box></draw:frame></office:presentation></office:body></office:document-content>"#
        );
        let after = before.replace("第二張投影片", "Phase 2 已修改");
        let report = compare_xml_semantics(
            before.as_bytes(),
            after.as_bytes(),
            Some(&named_frame_case()),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(report.expected_deltas, 1);
        assert_eq!(report.unexpected_deltas, 0);

        let wrong_frame = after.replace("P0SecondFrame", "other");
        assert_eq!(
            compare_xml_semantics(
                before.as_bytes(),
                wrong_frame.as_bytes(),
                Some(&named_frame_case()),
                &ExecutionControl::default()
            )
            .unwrap_err()
            .to_string(),
            "UNEXPECTED_SEMANTIC_DELTA"
        );
    }

    #[test]
    fn prefix_renamed_but_same_qname_binding_is_classifiable() {
        let before = r#"<r xmlns:a="urn:x"><a:n a:v="a:item">a:text</a:n></r>"#;
        let after = r#"<r xmlns:b="urn:x"><b:n b:v="b:item">b:text</b:n></r>"#;
        let report = compare_xml_semantics(
            before.as_bytes(),
            after.as_bytes(),
            None,
            &ExecutionControl::default(),
        )
        .unwrap();
        assert!(
            report
                .lexical_diffs
                .iter()
                .any(|diff| diff.code == "PREFIX_RENAME")
        );
    }

    #[test]
    fn qname_string_same_but_binding_changed_must_be_rejected() {
        let before = r#"<r xmlns:a="urn:x"><n v="a:item"/></r>"#;
        let after = r#"<r xmlns:a="urn:y"><n v="a:item"/></r>"#;
        assert_eq!(
            compare_xml_semantics(
                before.as_bytes(),
                after.as_bytes(),
                None,
                &ExecutionControl::default()
            )
            .unwrap_err()
            .to_string(),
            "UNEXPECTED_SEMANTIC_DELTA"
        );
    }

    #[test]
    fn all_loss_mutations_are_caught() {
        let mutations = [
            ALIEN.replace("<a:foreign a:qname=\"a:item\">", ""),
            ALIEN.replace("</a:foreign>", ""),
            ALIEN.replace(" a:qname=\"a:item\"", ""),
            ALIEN.replace("<!--keep-->", ""),
            ALIEN.replace("<?keep data?>", ""),
            ALIEN.replace("  保留  ", "保留"),
            ALIEN.replace("urn:oxodf:phase2:alien:inner", "urn:wrong"),
        ];
        for mutation in mutations {
            let result = compare_xml_semantics(
                ALIEN.as_bytes(),
                mutation.as_bytes(),
                None,
                &ExecutionControl::default(),
            );
            assert!(result.is_err());
        }
    }

    #[test]
    fn fixed_preservation_fixtures_all_have_only_expected_differences() {
        let fixture_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("fixtures/preservation");
        for case_path in fs::read_dir(fixture_root.join("cases")).unwrap() {
            let case_path = case_path.unwrap().path();
            let case: ReplaceTextCase =
                serde_json::from_slice(&fs::read(&case_path).unwrap()).unwrap();
            let source = fs::File::open(fixture_root.join(&case.source)).unwrap();
            let mut archive = ZipArchive::new(source).unwrap();
            let mut content = Vec::new();
            archive
                .by_name("content.xml")
                .unwrap()
                .read_to_end(&mut content)
                .unwrap();
            let mutation =
                replace_bookmark_text(&content, &case, &ExecutionControl::default()).unwrap();
            let report = compare_xml_semantics(
                &content,
                &mutation.bytes,
                Some(&case),
                &ExecutionControl::default(),
            )
            .unwrap_or_else(|error| panic!("{}: {error}", case.source));
            assert_eq!(report.expected_deltas, 1, "{}", case.source);
            assert_eq!(report.unexpected_deltas, 0, "{}", case.source);
            assert_eq!(report.unclassified_diff_count, 0, "{}", case.source);
        }
    }

    #[test]
    fn fixed_preservation_fixtures_unmodified_serialize_is_semantically_equivalent() {
        let fixture_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("fixtures/preservation");
        for case_path in fs::read_dir(fixture_root.join("cases")).unwrap() {
            let case_path = case_path.unwrap().path();
            let case: ReplaceTextCase =
                serde_json::from_slice(&fs::read(&case_path).unwrap()).unwrap();
            let source = fs::File::open(fixture_root.join(&case.source)).unwrap();
            let mut archive = ZipArchive::new(source).unwrap();
            let mut content = Vec::new();
            archive
                .by_name("content.xml")
                .unwrap()
                .read_to_end(&mut content)
                .unwrap();
            let serialization = serialize_xml_tree(&content, &ExecutionControl::default()).unwrap();
            let report = compare_xml_semantics(
                &content,
                &serialization.bytes,
                None,
                &ExecutionControl::default(),
            )
            .unwrap_or_else(|error| panic!("{}: {error}", case.source));
            assert_eq!(report.expected_deltas, 0, "{}", case.source);
            assert_eq!(report.unexpected_deltas, 0, "{}", case.source);
            assert_eq!(report.unclassified_diff_count, 0, "{}", case.source);
        }
    }
}
