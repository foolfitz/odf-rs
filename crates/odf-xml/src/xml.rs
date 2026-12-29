use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::limits::{ExecutionControl, ResourceLimits};
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::{NamespaceError, ResolveResult};
use quick_xml::reader::NsReader;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::Instant;
use xot::output::{NoopNormalizer, Output, TokenSerializeParameters};
use xot::{Node, Xot};

/// Step 3's parameters must match what `to_string()` expands to, field for field.
/// `to_string()` resolves to `serialize_xml_string(Default::default(), …)`; both
/// `output::xml::Parameters::default()` and `TokenSerializeParameters::default()`
/// expand to `cdata_section_elements=[]`, `unescaped_gt=false`.
const TOKEN_PARAMETERS: TokenSerializeParameters = TokenSerializeParameters {
    cdata_section_elements: Vec::new(),
    unescaped_gt: false,
};

pub const TEXT_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";
pub const DRAW_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0";
pub const XINCLUDE_NAMESPACE: &str = "http://www.w3.org/2001/XInclude";
pub const MAX_XML_DEPTH: u64 = 256;
pub const MAX_XML_ATTRIBUTES_PER_ELEMENT: u64 = 1_024;
pub const MAX_XML_NAME_BYTES: u64 = 1_024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplaceTextCase {
    pub source: String,
    pub output: String,
    pub part: String,
    pub anchor: TextAnchor,
    pub expected_matches: u64,
    pub before_text_sha256: String,
    pub replacement_text: String,
    pub after_text_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TextAnchor {
    pub kind: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmlScanReport {
    pub xml_bytes: u64,
    pub event_count: u64,
    pub element_count: u64,
    pub max_depth: u64,
    pub max_attributes_per_element: u64,
    pub max_name_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmlMutationReport {
    pub part: String,
    pub matches: u64,
    pub before_text_sha256: String,
    pub after_text_sha256: String,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub node_count_before: u64,
    pub node_count_after_reload: u64,
    pub preflight_millis: u64,
    pub parse_millis: u64,
    pub serialize_millis: u64,
    pub reload_millis: u64,
    pub scan: XmlScanReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlMutation {
    pub bytes: Vec<u8>,
    pub report: XmlMutationReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmlSerializationReport {
    pub part: String,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub node_count_before: u64,
    pub node_count_after_reload: u64,
    pub preflight_millis: u64,
    pub parse_millis: u64,
    pub serialize_millis: u64,
    pub reload_millis: u64,
    pub scan: XmlScanReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlSerialization {
    pub bytes: Vec<u8>,
    pub report: XmlSerializationReport,
}

pub fn preflight_xml(xml: &[u8], control: &ExecutionControl) -> Result<XmlScanReport> {
    preflight_xml_with_limits(xml, control, &ResourceLimits::default())
}

/// Preflight XML while assigning resource-limit diagnostics to its package
/// part rather than the legacy `content.xml` default.
pub fn preflight_xml_for_part(
    xml: &[u8],
    part: &str,
    control: &ExecutionControl,
) -> Result<XmlScanReport> {
    preflight_xml_with_limits_for_part(xml, part, control, &ResourceLimits::default(), Purpose::Any)
}

/// [`preflight_xml_for_part`] for a caller that only validates the part. It
/// differs in the XML declaration, processing instructions and one limit:
///
/// - The encoding may also be `US-ASCII` or `ASCII`, if every byte of the
///   part is ASCII: such a part is the same text in UTF-8.
/// - Only a well-formed declaration at the start may use the reserved
///   target `xml`. Its version must be 1.0 or 1.1.
/// - Too many namespace declarations on one element are
///   `XML_LIMIT_NAMESPACES` rather than `XML_MALFORMED`: the part may well
///   be well-formed.
pub fn preflight_xml_for_validation(
    xml: &[u8],
    part: &str,
    control: &ExecutionControl,
) -> Result<XmlScanReport> {
    preflight_xml_with_limits_for_part(
        xml,
        part,
        control,
        &ResourceLimits::default(),
        Purpose::Validation,
    )
}

/// What the part is preflighted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Any,
    Validation,
}

pub fn preflight_xml_with_limits(
    xml: &[u8],
    control: &ExecutionControl,
    limits: &ResourceLimits,
) -> Result<XmlScanReport> {
    preflight_xml_with_limits_for_part(xml, "content.xml", control, limits, Purpose::Any)
}

fn preflight_xml_with_limits_for_part(
    xml: &[u8],
    part: &str,
    control: &ExecutionControl,
    limits: &ResourceLimits,
    purpose: Purpose,
) -> Result<XmlScanReport> {
    let text = std::str::from_utf8(xml).map_err(|_| part_error("XML_ENCODING_UNSUPPORTED"))?;
    let mut reader = NsReader::from_str(text);
    reader.config_mut().check_end_names = true;
    reader.config_mut().allow_unmatched_ends = false;

    let mut report = XmlScanReport {
        xml_bytes: xml.len() as u64,
        event_count: 0,
        element_count: 0,
        max_depth: 0,
        max_attributes_per_element: 0,
        max_name_bytes: 0,
    };
    let mut depth = 0_u64;

    loop {
        control.check()?;
        let event = reader.read_event().map_err(|error| match error {
            quick_xml::Error::Namespace(NamespaceError::TooManyDeclarations(limit))
                if purpose == Purpose::Validation =>
            {
                let limit = limit as u64;
                PackageError::new(
                    Diagnostic::error("XML_LIMIT_NAMESPACES")
                        .part(part)
                        .boundary("xmlNamespacesPerElement", limit + 1, limit),
                )
            }
            _ => part_error("XML_MALFORMED"),
        })?;
        report.event_count += 1;
        match event {
            Event::Decl(declaration) => {
                if purpose == Purpose::Validation
                    && (report.event_count != 1 || !valid_declaration(&declaration))
                {
                    return Err(part_error("XML_MALFORMED"));
                }
                if let Some(encoding) = declaration.encoding() {
                    let encoding = encoding.map_err(|_| part_error("XML_MALFORMED"))?;
                    let encoding = std::str::from_utf8(encoding.as_ref())
                        .map_err(|_| part_error("XML_ENCODING_UNSUPPORTED"))?;
                    let is_one_of =
                        |names: [&str; 2]| names.iter().any(|n| encoding.eq_ignore_ascii_case(n));
                    let supported = is_one_of(["utf-8", "utf8"])
                        || purpose == Purpose::Validation
                            && is_one_of(["us-ascii", "ascii"])
                            && xml.is_ascii();
                    if !supported {
                        return Err(part_error("XML_ENCODING_UNSUPPORTED"));
                    }
                }
            }
            Event::DocType(_) => return Err(part_error("XML_DTD_FORBIDDEN")),
            Event::Start(start) => {
                depth += 1;
                inspect_start(&reader, &start, depth, &mut report, part, limits)?;
            }
            Event::Empty(start) => {
                inspect_start(&reader, &start, depth + 1, &mut report, part, limits)?
            }
            Event::End(end) => {
                let end_name = end.name();
                let raw_name = std::str::from_utf8(end_name.as_ref())
                    .map_err(|_| part_error("XML_ILLEGAL_QNAME"))?;
                if !is_qname(raw_name) {
                    return Err(part_error("XML_ILLEGAL_QNAME"));
                }
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| part_error("XML_MALFORMED"))?;
            }
            Event::GeneralRef(reference) => {
                let name = std::str::from_utf8(reference.as_ref())
                    .map_err(|_| part_error("XML_MALFORMED"))?;
                if !matches!(name, "lt" | "gt" | "amp" | "apos" | "quot") && !name.starts_with('#')
                {
                    return Err(part_error("XML_EXTERNAL_INPUT_FORBIDDEN"));
                }
                if let Some(character) = reference
                    .resolve_char_ref()
                    .map_err(|_| part_error("XML_ILLEGAL_CHARACTER"))?
                    && !is_xml_character(character)
                {
                    return Err(part_error("XML_ILLEGAL_CHARACTER"));
                }
            }
            Event::Text(text) => {
                let value = text.decode().map_err(|_| part_error("XML_MALFORMED"))?;
                enforce_xml_characters(&value)?;
            }
            Event::CData(text) => {
                let value = text.decode().map_err(|_| part_error("XML_MALFORMED"))?;
                enforce_xml_characters(&value)?;
            }
            Event::Comment(comment) => {
                let value = comment.decode().map_err(|_| part_error("XML_MALFORMED"))?;
                enforce_xml_characters(&value)?;
            }
            Event::PI(pi) => {
                let target =
                    std::str::from_utf8(pi.target()).map_err(|_| part_error("XML_MALFORMED"))?;
                if purpose == Purpose::Validation && target.eq_ignore_ascii_case("xml") {
                    return Err(part_error("XML_MALFORMED"));
                }
                if !is_ncname(target) {
                    return Err(part_error("XML_ILLEGAL_QNAME"));
                }
                let content =
                    std::str::from_utf8(pi.content()).map_err(|_| part_error("XML_MALFORMED"))?;
                enforce_xml_characters(content)?;
            }
            Event::Eof => break,
        }
    }
    if depth != 0 {
        return Err(part_error("XML_MALFORMED"));
    }
    Ok(report)
}

/// The declaration's pseudo-attributes have a fixed order and need white
/// space between them. The reader's attribute accessors check neither.
fn valid_declaration(bytes: &[u8]) -> bool {
    const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Some(mut rest) = text.strip_prefix("xml") else {
        return false;
    };
    // Consume a whole pseudo-attribute or leave the input untouched.
    let mut value = |name: &str| {
        let next = rest.trim_start_matches(SPACE);
        if next.len() == rest.len() {
            return None;
        }
        let quoted = next
            .strip_prefix(name)?
            .trim_start_matches(SPACE)
            .strip_prefix('=')?
            .trim_start_matches(SPACE);
        let quote = quoted.chars().next()?;
        if !matches!(quote, '\'' | '"') {
            return None;
        }
        let (value, tail) = quoted[1..].split_once(quote)?;
        rest = tail;
        Some(value)
    };
    matches!(value("version"), Some("1.0" | "1.1"))
        && value("encoding").is_none_or(valid_encoding_name)
        && matches!(value("standalone"), None | Some("yes" | "no"))
        && rest.trim_start_matches(SPACE).is_empty()
}

/// XML EncName. The ODF Toolkit validator also rejects the alias UTF8.
fn valid_encoding_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !name.eq_ignore_ascii_case("utf8")
}

fn inspect_start(
    reader: &NsReader<&[u8]>,
    start: &BytesStart<'_>,
    depth: u64,
    report: &mut XmlScanReport,
    part: &str,
    limits: &ResourceLimits,
) -> Result<()> {
    let start_name = start.name();
    let raw_name =
        std::str::from_utf8(start_name.as_ref()).map_err(|_| part_error("XML_ILLEGAL_QNAME"))?;
    if !is_qname(raw_name) {
        return Err(part_error("XML_ILLEGAL_QNAME"));
    }
    enforce_limit(
        "XML_LIMIT_DEPTH",
        "xmlDepth",
        depth,
        limits.max_xml_depth,
        part,
    )?;
    enforce_limit(
        "XML_LIMIT_NAME_BYTES",
        "xmlNameBytes",
        start.name().as_ref().len() as u64,
        limits.max_xml_name_bytes,
        part,
    )?;
    let (element_namespace, local_name) = reader.resolver().resolve_element(start.name());
    let element_namespace = resolved_namespace(element_namespace)?;
    if element_namespace.as_deref() == Some(XINCLUDE_NAMESPACE.as_bytes())
        && local_name.as_ref() == b"include"
    {
        return Err(part_error("XML_EXTERNAL_INPUT_FORBIDDEN"));
    }

    let mut attribute_count = 0_u64;
    let mut expanded_names = HashSet::new();
    for attribute in start.attributes() {
        let attribute = attribute.map_err(|_| part_error("XML_MALFORMED"))?;
        attribute_count += 1;
        enforce_limit(
            "XML_LIMIT_ATTRIBUTES",
            "xmlAttributesPerElement",
            attribute_count,
            limits.max_xml_attributes_per_element,
            part,
        )?;
        enforce_limit(
            "XML_LIMIT_NAME_BYTES",
            "xmlNameBytes",
            attribute.key.as_ref().len() as u64,
            limits.max_xml_name_bytes,
            part,
        )?;
        report.max_name_bytes = report
            .max_name_bytes
            .max(attribute.key.as_ref().len() as u64);
        let raw_attribute_name = std::str::from_utf8(attribute.key.as_ref())
            .map_err(|_| part_error("XML_ILLEGAL_QNAME"))?;
        if !is_qname(raw_attribute_name) {
            return Err(part_error("XML_ILLEGAL_QNAME"));
        }
        let value = attribute
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|_| part_error("XML_MALFORMED"))?;
        enforce_xml_characters(&value)?;
        if attribute.key.as_namespace_binding().is_some() {
            continue;
        }
        let (namespace, local_name) = reader.resolver().resolve_attribute(attribute.key);
        let namespace = resolved_namespace(namespace)?.unwrap_or_default();
        let expanded = (namespace, local_name.as_ref().to_vec());
        if !expanded_names.insert(expanded) {
            return Err(part_error("XML_DUPLICATE_EXPANDED_ATTRIBUTE"));
        }
    }

    report.element_count += 1;
    report.max_depth = report.max_depth.max(depth);
    report.max_attributes_per_element = report.max_attributes_per_element.max(attribute_count);
    report.max_name_bytes = report
        .max_name_bytes
        .max(start.name().as_ref().len() as u64);
    Ok(())
}

fn resolved_namespace(result: ResolveResult<'_>) -> Result<Option<Vec<u8>>> {
    match result {
        ResolveResult::Unbound => Ok(None),
        ResolveResult::Bound(namespace) => Ok(Some(namespace.as_ref().to_vec())),
        ResolveResult::Unknown(_) => Err(part_error("XML_UNBOUND_PREFIX")),
    }
}

fn enforce_limit(code: &str, name: &str, actual: u64, allowed: u64, part: &str) -> Result<()> {
    if actual > allowed {
        return Err(PackageError::new(
            Diagnostic::error(code)
                .part(part)
                .boundary(name, actual, allowed),
        ));
    }
    Ok(())
}

pub fn replace_bookmark_text(
    xml: &[u8],
    case: &ReplaceTextCase,
    control: &ExecutionControl,
) -> Result<XmlMutation> {
    validate_case(case)?;
    let started = Instant::now();
    let scan = preflight_xml(xml, control)?;
    let preflight_millis = elapsed_millis(started);

    let input = std::str::from_utf8(xml).map_err(|_| part_error("XML_ENCODING_UNSUPPORTED"))?;
    let parse_started = Instant::now();
    let mut xot = Xot::new();
    let document = xot
        .parse(input)
        .map_err(|_| part_error("XML_TREE_PARSE_FAILED"))?;
    let parse_millis = elapsed_millis(parse_started);
    let node_count_before = xot.descendants(document).count() as u64;

    let matches = find_anchors(&xot, document, case);
    if matches.len() as u64 != case.expected_matches {
        let code = match matches.len() {
            0 => "TARGET_MISSING",
            _ => "TARGET_DUPLICATE",
        };
        return Err(PackageError::new(
            Diagnostic::error(code).part("content.xml").boundary(
                "targetMatches",
                matches.len() as u64,
                case.expected_matches,
            ),
        ));
    }
    let anchor = matches[0];
    let text_node = target_text(&xot, anchor, &case.anchor.kind)?;
    let before_text = xot
        .text_str(text_node)
        .ok_or_else(|| part_error("TARGET_NOT_SIMPLE_TEXT"))?;
    let before_hash = sha256(before_text.as_bytes());
    if before_hash != case.before_text_sha256 {
        return Err(part_error("TARGET_BEFORE_HASH_MISMATCH"));
    }
    let expected_after_hash = sha256(case.replacement_text.as_bytes());
    if expected_after_hash != case.after_text_sha256 {
        return Err(part_error("CASE_AFTER_HASH_MISMATCH"));
    }

    xot.text_mut(text_node)
        .ok_or_else(|| part_error("TARGET_NOT_SIMPLE_TEXT"))?
        .set(case.replacement_text.clone());
    let serialize_started = Instant::now();
    let output =
        serialize_tree_to_string(&xot, document).map_err(|_| part_error("XML_SERIALIZE_FAILED"))?;
    let serialize_millis = elapsed_millis(serialize_started);
    control.check()?;

    let reload_started = Instant::now();
    let reload_scan = preflight_xml(output.as_bytes(), control)?;
    let mut reload_xot = Xot::new();
    let reload_document = reload_xot
        .parse(&output)
        .map_err(|_| part_error("XML_RELOAD_FAILED"))?;
    let node_count_after_reload = reload_xot.descendants(reload_document).count() as u64;
    let reload_matches = find_anchors(&reload_xot, reload_document, case);
    if reload_matches.len() as u64 != case.expected_matches {
        return Err(part_error("TARGET_RELOAD_CARDINALITY_MISMATCH"));
    }
    let reload_text = target_text(&reload_xot, reload_matches[0], &case.anchor.kind)?;
    let after_hash = sha256(
        reload_xot
            .text_str(reload_text)
            .ok_or_else(|| part_error("TARGET_NOT_SIMPLE_TEXT"))?
            .as_bytes(),
    );
    if after_hash != case.after_text_sha256 {
        return Err(part_error("TARGET_AFTER_HASH_MISMATCH"));
    }
    let reload_millis = elapsed_millis(reload_started);

    Ok(XmlMutation {
        bytes: output.as_bytes().to_vec(),
        report: XmlMutationReport {
            part: "content.xml".to_owned(),
            matches: matches.len() as u64,
            before_text_sha256: before_hash,
            after_text_sha256: after_hash,
            input_bytes: xml.len() as u64,
            output_bytes: output.len() as u64,
            node_count_before,
            node_count_after_reload,
            preflight_millis,
            parse_millis,
            serialize_millis,
            reload_millis,
            scan: reload_scan.max_with(scan),
        },
    })
}

/// Serialization that preserves already-parsed values exactly.
///
/// `xot`'s serializer writes whitespace characters as **literal characters** rather
/// than character references (`entity::serialize_attribute` only escapes `& < ' "`,
/// `serialize_text` only escapes `& < >`). Per XML 1.0 §3.3.3 (attribute-value
/// normalization) and §2.11 (end-of-line handling), a literal `#x9`/`#xA`/`#xD` is
/// **required** to be replaced on the next parse ⇒ a single round trip changes the
/// value. This function corrects that.
///
/// # Three-step approach
///
/// 1. Call `to_string()` first. On `Err`, propagate it unchanged, so the caller's
///    error mapping is untouched and **there is no panic path**.
/// 2. Scan the tree: does any attribute value contain `#x9`/`#xA`/`#xD`, or any text
///    node contain `#xD`? **If not, return step 1's string as-is, without touching a
///    single byte** (this follows directly from how the check is built).
/// 3. Only when something was detected, rebuild via `tokens()`, rewriting **both**
///    attribute and text tokens.
///
/// # Why step 3 cannot panic
///
/// `Xot::tokens()` calls `.unwrap()` on `render_output()` inside its iterator, while
/// `to_string()` returns a `Result`. Both go through **the same** `gen_outputs`
/// sequence, **the same** initial `XmlSerializer` state, and **the same**
/// `render_output`; the extra failure sources `to_string()` has on top of that
/// (`String::from_utf8`, I/O) cannot fail here. So step 1 returning `Ok` implies every
/// `.unwrap()` in step 3 must succeed.
///
/// **This relies on an internal implementation property of the pinned `xot` version,
/// not a public contract.** All four of the following must hold, or the implication
/// breaks:
/// 1. The tree must not change between the two steps — guaranteed here by holding
///    `&Xot`, which the borrow checker enforces;
/// 2. The parameters must match — step 3 uses [`TOKEN_PARAMETERS`], which matches what
///    `to_string()` expands to field for field;
/// 3. Both use the same normalizer (`NoopNormalizer`);
/// 4. **Any `xot` version upgrade must re-verify this implication.**
///
/// # A channel this does not cover
///
/// `Output::Prefix` (an `xmlns:*` declaration's value) is written by `xot` with
/// **no escaping at all**. It needs no handling here **only because** the pinned
/// `xot` version does not expand character references inside `xmlns` values during
/// parsing — that value passes through byte-for-byte. This is likewise
/// version-sensitive internal behavior, pinned down by a test.
#[doc(hidden)]
pub fn serialize_tree_to_string(
    xot: &Xot,
    document: Node,
) -> std::result::Result<String, xot::Error> {
    // Step 1: the fallible serialization. This call also serves as the panic-free
    // gate for step 3.
    let rendered = xot.to_string(document)?;

    // Step 2: detection. Scan the **tree**, not the output string — a literal `\t`/`\n`
    // is legal and must be kept in text content but is a defect in an attribute value,
    // and a position-blind string scan cannot tell the two cases apart.
    if !tree_needs_character_references(xot, document) {
        return Ok(rendered);
    }

    // Step 3: post-token editing. **Does not rebuild from the raw value** — it only
    // replaces the target characters within the already-rendered token text, so
    // "replacing a character that isn't there" is a no-op.
    let mut out = String::with_capacity(rendered.len() + 16);
    for (_, output, token) in xot.tokens(document, TOKEN_PARAMETERS, NoopNormalizer) {
        if token.space {
            out.push(' ');
        }
        match output {
            Output::Attribute(_, _) => out.push_str(&escape_attribute_token(&token.text)),
            Output::Text(_) => out.push_str(&token.text.replace('\r', "&#13;")),
            _ => out.push_str(&token.text),
        }
    }
    Ok(out)
}

/// An attribute token has the shape `fullname="escaped-value"`. **Only what follows
/// the first `="` is replaced** — an XML Name cannot contain `=`, `"`, or whitespace,
/// so this is defense in depth around a **programmatically constructed name**.
fn escape_attribute_token(token: &str) -> String {
    let Some(split) = token.find("=\"") else {
        return token.to_owned();
    };
    let (name, value) = token.split_at(split + 2);
    let mut out = String::with_capacity(token.len() + 12);
    out.push_str(name);
    for character in value.chars() {
        match character {
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
    out
}

/// Attribute values are checked against all three characters; text nodes are checked
/// only for `#xD`. Comments and processing instructions are not checked at all —
/// character references are not recognized inside them, and a literal `#xD` there is
/// already eliminated by end-of-line handling before parsing.
fn tree_needs_character_references(xot: &Xot, document: Node) -> bool {
    xot.descendants(document).any(|node| {
        if let Some(text) = xot.text(node) {
            return text.get().contains('\r');
        }
        xot.attributes(node)
            .iter()
            .any(|(_, value)| value.contains(['\t', '\n', '\r']))
    })
}

pub fn serialize_xml_tree(xml: &[u8], control: &ExecutionControl) -> Result<XmlSerialization> {
    let started = Instant::now();
    let scan = preflight_xml(xml, control)?;
    let preflight_millis = elapsed_millis(started);
    let input = std::str::from_utf8(xml).map_err(|_| part_error("XML_ENCODING_UNSUPPORTED"))?;

    let parse_started = Instant::now();
    let mut xot = Xot::new();
    let document = xot
        .parse(input)
        .map_err(|_| part_error("XML_TREE_PARSE_FAILED"))?;
    let parse_millis = elapsed_millis(parse_started);
    let node_count_before = xot.descendants(document).count() as u64;

    let serialize_started = Instant::now();
    let output =
        serialize_tree_to_string(&xot, document).map_err(|_| part_error("XML_SERIALIZE_FAILED"))?;
    let serialize_millis = elapsed_millis(serialize_started);
    control.check()?;

    let reload_started = Instant::now();
    let reload_scan = preflight_xml(output.as_bytes(), control)?;
    let mut reload_xot = Xot::new();
    let reload_document = reload_xot
        .parse(&output)
        .map_err(|_| part_error("XML_RELOAD_FAILED"))?;
    let node_count_after_reload = reload_xot.descendants(reload_document).count() as u64;
    let reload_millis = elapsed_millis(reload_started);

    Ok(XmlSerialization {
        bytes: output.as_bytes().to_vec(),
        report: XmlSerializationReport {
            part: "content.xml".to_owned(),
            input_bytes: xml.len() as u64,
            output_bytes: output.len() as u64,
            node_count_before,
            node_count_after_reload,
            preflight_millis,
            parse_millis,
            serialize_millis,
            reload_millis,
            scan: reload_scan.max_with(scan),
        },
    })
}

impl XmlScanReport {
    fn max_with(mut self, other: Self) -> Self {
        self.xml_bytes = self.xml_bytes.max(other.xml_bytes);
        self.event_count = self.event_count.max(other.event_count);
        self.element_count = self.element_count.max(other.element_count);
        self.max_depth = self.max_depth.max(other.max_depth);
        self.max_attributes_per_element = self
            .max_attributes_per_element
            .max(other.max_attributes_per_element);
        self.max_name_bytes = self.max_name_bytes.max(other.max_name_bytes);
        self
    }
}

fn validate_case(case: &ReplaceTextCase) -> Result<()> {
    if case.part != "content.xml" {
        return Err(part_error("CASE_PART_UNSUPPORTED"));
    }
    if !matches!(case.anchor.kind.as_str(), "bookmark" | "named-frame")
        || case.anchor.name.is_empty()
    {
        return Err(part_error("CASE_ANCHOR_UNSUPPORTED"));
    }
    if case.expected_matches != 1 {
        return Err(part_error("CASE_MATCH_COUNT_UNSUPPORTED"));
    }
    if case.replacement_text.contains(['<', '>', '&']) {
        return Err(part_error("REPLACEMENT_TEXT_INVALID"));
    }
    if !is_xml_text(&case.replacement_text) {
        return Err(part_error("REPLACEMENT_TEXT_INVALID"));
    }
    if !is_sha256(&case.before_text_sha256) || !is_sha256(&case.after_text_sha256) {
        return Err(part_error("CASE_HASH_INVALID"));
    }
    Ok(())
}

fn find_anchors(xot: &Xot, document: Node, case: &ReplaceTextCase) -> Vec<Node> {
    xot.descendants(document)
        .filter(|node| {
            let Some(element) = xot.element(*node) else {
                return false;
            };
            let (local, namespace) = xot.name_ns_str(element.name());
            let (expected_local, expected_namespace) = match case.anchor.kind.as_str() {
                "bookmark" => ("bookmark", TEXT_NAMESPACE),
                "named-frame" => ("frame", DRAW_NAMESPACE),
                _ => return false,
            };
            if local != expected_local || namespace != expected_namespace {
                return false;
            }
            xot.attributes(*node).iter().any(|(name, value)| {
                let (local, namespace) = xot.name_ns_str(name);
                local == "name"
                    && namespace == expected_namespace
                    && value.as_str() == case.anchor.name.as_str()
            })
        })
        .collect()
}

fn target_text(xot: &Xot, anchor: Node, kind: &str) -> Result<Node> {
    match kind {
        "bookmark" => simple_bookmark_text(xot, anchor),
        "named-frame" => simple_named_frame_text(xot, anchor),
        _ => Err(part_error("CASE_ANCHOR_UNSUPPORTED")),
    }
}

fn simple_bookmark_text(xot: &Xot, anchor: Node) -> Result<Node> {
    let parent = xot
        .parent(anchor)
        .ok_or_else(|| part_error("TARGET_NOT_SIMPLE_TEXT"))?;
    let Some(parent_element) = xot.element(parent) else {
        return Err(part_error("TARGET_NOT_SIMPLE_TEXT"));
    };
    let (local, namespace) = xot.name_ns_str(parent_element.name());
    if namespace != TEXT_NAMESPACE || !matches!(local, "p" | "h") {
        return Err(part_error("TARGET_NOT_SIMPLE_TEXT"));
    }
    let children: Vec<_> = xot.children(parent).collect();
    if children.len() != 2 || children[0] != anchor || !xot.is_text(children[1]) {
        return Err(part_error("TARGET_NOT_SIMPLE_TEXT"));
    }
    Ok(children[1])
}

fn simple_named_frame_text(xot: &Xot, anchor: Node) -> Result<Node> {
    let blocks: Vec<_> = xot
        .descendants(anchor)
        .filter(|node| {
            let Some(element) = xot.element(*node) else {
                return false;
            };
            let (local, namespace) = xot.name_ns_str(element.name());
            namespace == TEXT_NAMESPACE && matches!(local, "p" | "h")
        })
        .collect();
    if blocks.len() != 1 {
        return Err(part_error("TARGET_NOT_SIMPLE_TEXT"));
    }
    let children: Vec<_> = xot.children(blocks[0]).collect();
    if children.len() != 1 || !xot.is_text(children[0]) {
        return Err(part_error("TARGET_NOT_SIMPLE_TEXT"));
    }
    Ok(children[0])
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_xml_text(value: &str) -> bool {
    value.chars().all(is_xml_character)
}

fn is_xml_character(character: char) -> bool {
    matches!(character, '\u{9}' | '\u{A}' | '\u{D}')
        || ('\u{20}'..='\u{D7FF}').contains(&character)
        || ('\u{E000}'..='\u{FFFD}').contains(&character)
        || ('\u{10000}'..='\u{10FFFF}').contains(&character)
}

fn enforce_xml_characters(value: &str) -> Result<()> {
    if !is_xml_text(value) {
        return Err(part_error("XML_ILLEGAL_CHARACTER"));
    }
    Ok(())
}

fn is_qname(value: &str) -> bool {
    let mut parts = value.split(':');
    let first = parts.next().unwrap_or_default();
    let second = parts.next();
    if parts.next().is_some() {
        return false;
    }
    is_ncname(first) && second.is_none_or(is_ncname)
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
        character == '_'
            || character == '-'
            || character == '.'
            || character == '\u{B7}'
            || character.is_alphanumeric()
    })
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn elapsed_millis(started: Instant) -> u64 {
    started.elapsed().as_millis().try_into().unwrap_or(u64::MAX)
}

fn part_error(code: &str) -> PackageError {
    PackageError::new(Diagnostic::error(code).part("content.xml"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Read;
    use std::path::PathBuf;
    use zip::ZipArchive;

    #[test]
    fn many_processing_instructions_and_declarations_take_linear_time() {
        let declaration = r#"<?xml version="1.0" encoding="us-ascii"?>"#;
        let xml = format!(
            "{declaration}<a>{}</a>",
            "<?xml-stylesheet?>".repeat(200_000)
        );
        let control = ExecutionControl::new(std::time::Duration::from_secs(10));
        preflight_xml_for_validation(xml.as_bytes(), "content.xml", &control).expect("in time");
        let xml = format!("{}<a/>", declaration.repeat(200_000));
        let error =
            preflight_xml_for_validation(xml.as_bytes(), "content.xml", &control).unwrap_err();
        assert_eq!(error.to_string(), "XML_MALFORMED");
    }

    // ---- Fidelity of already-parsed values ----

    /// Serializes XML through the helper and returns the output string.
    fn serialize_roundtrip(source: &str) -> String {
        let mut xot = Xot::new();
        let document = xot.parse(source).expect("parse");
        serialize_tree_to_string(&xot, document).expect("serialize")
    }

    /// Reads the parsed **value** of the `t:v` attribute (not its lexical spelling).
    fn parsed_attribute_value(xml: &str) -> String {
        let mut xot = Xot::new();
        let document = xot.parse(xml).expect("parse");
        let root = xot.document_element(document).expect("root");
        let (_, value) = xot
            .attributes(root)
            .iter()
            .find(|(name, _)| xot.name_ns_str(*name).0 == "v")
            .expect("t:v");
        value.to_owned()
    }

    fn parsed_text_value(xml: &str) -> String {
        let mut xot = Xot::new();
        let document = xot.parse(xml).expect("parse");
        xot.descendants(document)
            .filter_map(|node| xot.text(node).map(|t| t.get().to_owned()))
            .collect()
    }

    /// The three whitespace characters in an attribute value survive round trip
    /// byte-for-byte.
    #[test]
    fn attribute_value_whitespace_character_references_survive_roundtrip() {
        for (reference, expected) in [("&#9;", '\t'), ("&#10;", '\n'), ("&#13;", '\r')] {
            let source = format!(r#"<r xmlns:t="urn:t" t:v="a{reference}b"/>"#);
            let output = serialize_roundtrip(&source);
            assert!(
                output.contains(reference),
                "output must retain {reference}, got {output:?}"
            );
            assert_eq!(
                parsed_attribute_value(&output),
                format!("a{expected}b"),
                "the value after round trip must equal the input"
            );
        }
    }

    /// `&#13;` in **text content** likewise survives round trip.
    #[test]
    fn text_content_cr_reference_survives_roundtrip() {
        let source = r#"<r xmlns:t="urn:t">a&#13;b</r>"#;
        let output = serialize_roundtrip(source);
        assert!(output.contains("&#13;"), "got {output:?}");
        assert_eq!(parsed_text_value(&output), "a\rb");
    }

    /// Control case: `&#9;`/`&#10;` in text content already survive round trip without
    /// help, so the set of characters that need escaping differs by position rather
    /// than being arbitrary.
    #[test]
    fn text_content_tab_and_lf_need_no_escaping() {
        for (reference, expected) in [("&#9;", '\t'), ("&#10;", '\n')] {
            let source = format!(r#"<r xmlns:t="urn:t">a{reference}b</r>"#);
            let output = serialize_roundtrip(&source);
            assert_eq!(parsed_text_value(&output), format!("a{expected}b"));
        }
    }

    /// `serialize(parse(out)) == out` — this does not hold without the fix.
    #[test]
    fn affected_documents_reach_a_serialization_fixed_point() {
        let source = r#"<r xmlns:t="urn:t" t:v="a&#10;b">c&#13;d</r>"#;
        let once = serialize_roundtrip(source);
        let twice = serialize_roundtrip(&once);
        assert_eq!(
            once, twice,
            "the second serialization must be byte-identical"
        );
    }

    /// Multiple nodes / mixed content — **every** occurrence must be rewritten, not
    /// just the first one.
    #[test]
    fn all_occurrences_in_mixed_content_are_rewritten() {
        let source = concat!(
            r#"<r xmlns:t="urn:t" t:v="a&#10;b">"#,
            r#"x&#13;y<c t:v="p&#9;q">z&#13;w</c>tail&#13;"#,
            r#"</r>"#
        );
        let output = serialize_roundtrip(source);
        assert_eq!(
            output.matches("&#13;").count(),
            3,
            "expected three CR occurrences: {output:?}"
        );
        assert_eq!(output.matches("&#10;").count(), 1, "{output:?}");
        assert_eq!(output.matches("&#9;").count(), 1, "{output:?}");
        assert!(
            !output.contains('\r'),
            "must not leave a literal CR behind: {output:?}"
        );
    }

    /// Error path: a tree missing a prefix must return `Err`, **not panic** — this
    /// guards step 1's gate against a half-finished implementation that turns an
    /// error into a panic.
    #[test]
    fn missing_prefix_tree_returns_err_not_panic() {
        let mut xot = Xot::new();
        let namespace = xot.add_namespace("urn:example");
        let name = xot.add_name_ns("e", namespace);
        let child = xot.new_element(name);
        let root_name = xot.add_name("r");
        let root = xot.new_element(root_name);
        xot.append(root, child).unwrap();
        let document = xot.new_document_with_element(root).unwrap();
        assert!(
            serialize_tree_to_string(&xot, document).is_err(),
            "a tree missing a prefix must return Err"
        );
    }

    /// Property check: as long as no attribute contains TAB/LF/CR and no text node
    /// contains CR, the helper's output must be **byte-identical** to
    /// `xot.to_string()`. This generalizes a small set of fixed examples into a
    /// property that holds for any input meeting that condition.
    #[test]
    fn output_matches_to_string_byte_for_byte_without_target_characters() {
        let sources = [
            r#"<r xmlns:t="urn:t" t:a="1" t:b="x y"><c/>text<!--k--><?pi d?></r>"#,
            r#"<r xmlns:t="urn:t">a&#9;b&#10;c</r>"#,
            r#"<r><a x="&quot;&amp;&lt;"/><b/></r>"#,
            r#"<r xmlns:t="urn:t" t:v=""><c t:v="z"/></r>"#,
        ];
        for source in sources {
            let mut xot = Xot::new();
            let document = xot.parse(source).expect("parse");
            let baseline = xot.to_string(document).expect("to_string");
            let helper = serialize_tree_to_string(&xot, document).expect("helper");
            assert_eq!(
                helper, baseline,
                "source {source:?} must not produce any byte difference"
            );
        }
    }

    /// Load-bearing precondition: `xot` does not expand character references inside
    /// `xmlns:*` values.
    ///
    /// The detector only scans attribute values and text nodes; `Output::Prefix` is a
    /// third, unescaped pass-through channel. It needs no handling **only because**
    /// this precondition holds. **This test must be re-run on any `xot` upgrade.**
    #[test]
    fn xmlns_declaration_character_references_are_not_expanded() {
        let source = r#"<r xmlns:p="urn:x&#10;y" p:b="v&#10;w"><c/></r>"#;
        let mut xot = Xot::new();
        let document = xot.parse(source).expect("parse");
        let root = xot.document_element(document).expect("root");
        let stored: Vec<String> = xot
            .namespaces(root)
            .iter()
            .map(|(_, ns)| xot.namespace_str(*ns).to_owned())
            .collect();
        assert!(
            stored.iter().any(|value| value == "urn:x&#10;y"),
            "xmlns value must keep its unexpanded original spelling, got {stored:?}"
        );
        let output = serialize_tree_to_string(&xot, document).expect("serialize");
        assert!(
            output.contains(r#"xmlns:p="urn:x&#10;y""#),
            "xmlns value must be echoed back byte-for-byte: {output:?}"
        );
    }

    /// Structural check: outside this file's central helper, production source in
    /// any workspace crate must not have a second direct call site for
    /// `Xot::to_string()`.
    ///
    /// A single unguarded call site tends to get copy-pasted; without pinning this
    /// down, the next new serialization point would repeat the same mistake.
    /// **Scoped to production source** — test code may call it directly and is
    /// outside this assertion.
    #[test]
    fn production_code_has_a_single_call_site_for_to_string() {
        // Every crate's `src` under the workspace `crates/` directory, not just this
        // crate's: a call site moved into another crate must still be caught.
        let crates_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut offenders = Vec::new();
        let mut stack: Vec<PathBuf> = fs::read_dir(&crates_root)
            .expect("read_dir")
            .map(|entry| entry.expect("entry").path().join("src"))
            .filter(|source_root| source_root.is_dir())
            .collect();
        while let Some(path) = stack.pop() {
            for entry in fs::read_dir(&path).expect("read_dir") {
                let entry = entry.expect("entry").path();
                if entry.is_dir() {
                    stack.push(entry);
                    continue;
                }
                if entry.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let text = fs::read_to_string(&entry).expect("read");
                // Scan only the production section — anything after `#[cfg(test)]`
                // doesn't count (a test may deliberately call `to_string()` directly
                // as a baseline, as one of the tests above does).
                let production = text.split("\n#[cfg(test)]").next().unwrap_or(&text);
                for (index, line) in production.lines().enumerate() {
                    if !line.contains(".to_string(") {
                        continue;
                    }
                    // Only `to_string(<expr>)` calls that take an argument are Xot's
                    // serializer; `x.to_string()` is the Display trait and doesn't
                    // count.
                    let Some(rest) = line.split(".to_string(").nth(1) else {
                        continue;
                    };
                    if rest.starts_with(')') {
                        continue;
                    }
                    let relative = entry.strip_prefix(&crates_root).unwrap_or(&entry);
                    offenders.push(format!("{}:{}", relative.display(), index + 1));
                }
            }
        }
        assert_eq!(
            offenders.len(),
            1,
            "production code should have exactly one direct call site in the central \
             helper, got {offenders:?}"
        );
        assert!(
            offenders[0].starts_with("odf-xml/src/xml.rs:"),
            "the sole call site must be inside the xml.rs helper, got {offenders:?}"
        );
    }

    fn case(before: &str, replacement: &str) -> ReplaceTextCase {
        ReplaceTextCase {
            source: "source.odt".to_owned(),
            output: "output.odt".to_owned(),
            part: "content.xml".to_owned(),
            anchor: TextAnchor {
                kind: "bookmark".to_owned(),
                name: "p2-target".to_owned(),
            },
            expected_matches: 1,
            before_text_sha256: sha256(before.as_bytes()),
            replacement_text: replacement.to_owned(),
            after_text_sha256: sha256(replacement.as_bytes()),
        }
    }

    fn document(text: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="{TEXT_NAMESPACE}"><office:body><office:text><text:p><text:bookmark text:name="p2-target"/>{text}</text:p></office:text></office:body></office:document-content>"#
        )
    }

    fn named_frame_case(before: &str, replacement: &str) -> ReplaceTextCase {
        let mut value = case(before, replacement);
        value.anchor.kind = "named-frame".to_owned();
        value.anchor.name = "P0SecondFrame".to_owned();
        value.source = "source.odp".to_owned();
        value.output = "output.odp".to_owned();
        value
    }

    fn frame(body: &str) -> String {
        format!(
            r#"<draw:frame draw:name="P0SecondFrame"><draw:text-box>{body}</draw:text-box></draw:frame>"#
        )
    }

    fn named_frame_document(body: &str) -> String {
        format!(
            r#"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="{TEXT_NAMESPACE}" xmlns:draw="{DRAW_NAMESPACE}"><office:body><office:presentation>{}</office:presentation></office:body></office:document-content>"#,
            frame(body)
        )
    }

    #[test]
    fn replace_bookmark_text_locates_by_expanded_qname_and_edits_single_text() {
        let input = document("原文");
        let result = replace_bookmark_text(
            input.as_bytes(),
            &case("原文", "新文字"),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(result.report.matches, 1);
        assert_eq!(
            result.report.node_count_before,
            result.report.node_count_after_reload
        );
        assert!(String::from_utf8(result.bytes).unwrap().contains("新文字"));
    }

    #[test]
    fn named_frame_unique_simple_target_editable_and_invalid_shapes_fail_closed() {
        let input = named_frame_document("<text:p>第二張投影片</text:p>");
        let result = replace_bookmark_text(
            input.as_bytes(),
            &named_frame_case("第二張投影片", "Phase 2 已修改"),
            &ExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(result.report.matches, 1);

        let missing = input.replace("P0SecondFrame", "other");
        assert_eq!(
            replace_bookmark_text(
                missing.as_bytes(),
                &named_frame_case("第二張投影片", "新文"),
                &ExecutionControl::default()
            )
            .unwrap_err()
            .to_string(),
            "TARGET_MISSING"
        );
        let duplicate = named_frame_document(
            "<text:p>第二張投影片</text:p></draw:text-box></draw:frame><draw:frame draw:name=\"P0SecondFrame\"><draw:text-box><text:p>第二張投影片</text:p>",
        );
        assert_eq!(
            replace_bookmark_text(
                duplicate.as_bytes(),
                &named_frame_case("第二張投影片", "新文"),
                &ExecutionControl::default()
            )
            .unwrap_err()
            .to_string(),
            "TARGET_DUPLICATE"
        );
        for invalid_body in [
            "<text:p>第二張投影片</text:p><text:p>額外</text:p>",
            "<text:p><text:span>第二張投影片</text:span></text:p>",
        ] {
            let invalid = named_frame_document(invalid_body);
            assert_eq!(
                replace_bookmark_text(
                    invalid.as_bytes(),
                    &named_frame_case("第二張投影片", "新文"),
                    &ExecutionControl::default()
                )
                .unwrap_err()
                .to_string(),
                "TARGET_NOT_SIMPLE_TEXT"
            );
        }
    }

    #[test]
    fn replacement_text_resembling_markup_is_rejected_not_parsed_as_raw_xml() {
        let error = replace_bookmark_text(
            document("原文").as_bytes(),
            &case("原文", "<text:span>錯誤</text:span>"),
            &ExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "REPLACEMENT_TEXT_INVALID");
    }

    #[test]
    fn dtd_and_external_input_are_rejected_before_tree_parsing() {
        let dtd = br#"<!DOCTYPE a [<!ENTITY e SYSTEM "file:///etc/passwd">]><a>&e;</a>"#;
        assert_eq!(
            preflight_xml(dtd, &ExecutionControl::default())
                .unwrap_err()
                .to_string(),
            "XML_DTD_FORBIDDEN"
        );
        let xinclude = br#"<a xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd"/></a>"#;
        assert_eq!(
            preflight_xml(xinclude, &ExecutionControl::default())
                .unwrap_err()
                .to_string(),
            "XML_EXTERNAL_INPUT_FORBIDDEN"
        );
    }

    #[test]
    fn unbound_prefix_and_duplicate_expanded_attribute_are_rejected() {
        assert_eq!(
            preflight_xml(b"<p:root/>", &ExecutionControl::default())
                .unwrap_err()
                .to_string(),
            "XML_UNBOUND_PREFIX"
        );
        let duplicate = br#"<a xmlns:x="u" xmlns:y="u" x:n="1" y:n="2"/>"#;
        assert_eq!(
            preflight_xml(duplicate, &ExecutionControl::default())
                .unwrap_err()
                .to_string(),
            "XML_DUPLICATE_EXPANDED_ATTRIBUTE"
        );
    }

    #[test]
    fn illegal_qname_characters_and_unsupported_encoding_are_rejected() {
        assert_eq!(
            preflight_xml(b"<1bad/>", &ExecutionControl::default())
                .unwrap_err()
                .to_string(),
            "XML_ILLEGAL_QNAME"
        );
        assert_eq!(
            preflight_xml(b"<a>bad\0text</a>", &ExecutionControl::default())
                .unwrap_err()
                .to_string(),
            "XML_ILLEGAL_CHARACTER"
        );
        assert_eq!(
            preflight_xml(
                br#"<?xml version="1.0" encoding="ISO-8859-1"?><a/>"#,
                &ExecutionControl::default()
            )
            .unwrap_err()
            .to_string(),
            "XML_ENCODING_UNSUPPORTED"
        );
        assert_eq!(
            preflight_xml(b"<a>&external;</a>", &ExecutionControl::default())
                .unwrap_err()
                .to_string(),
            "XML_EXTERNAL_INPUT_FORBIDDEN"
        );
        assert_eq!(
            preflight_xml(b"<a><b>", &ExecutionControl::default())
                .unwrap_err()
                .to_string(),
            "XML_MALFORMED"
        );
    }

    #[test]
    fn depth_boundary_256_is_accepted_and_257_is_rejected() {
        let boundary = format!("{}{}", "<a>".repeat(256), "</a>".repeat(256));
        assert_eq!(
            preflight_xml(boundary.as_bytes(), &ExecutionControl::default())
                .unwrap()
                .max_depth,
            256
        );
        let over = format!("{}{}", "<a>".repeat(257), "</a>".repeat(257));
        assert_eq!(
            preflight_xml(over.as_bytes(), &ExecutionControl::default())
                .unwrap_err()
                .to_string(),
            "XML_LIMIT_DEPTH"
        );
    }

    #[test]
    fn attribute_count_and_name_length_boundaries_are_enforced() {
        let attributes = (0..MAX_XML_ATTRIBUTES_PER_ELEMENT)
            .map(|index| format!(" a{index}=\"\""))
            .collect::<String>();
        let boundary = format!("<a{attributes}/>");
        assert_eq!(
            preflight_xml(boundary.as_bytes(), &ExecutionControl::default())
                .unwrap()
                .max_attributes_per_element,
            MAX_XML_ATTRIBUTES_PER_ELEMENT
        );
        let over = format!("<a{attributes} over=\"\"/>");
        assert_eq!(
            preflight_xml(over.as_bytes(), &ExecutionControl::default())
                .unwrap_err()
                .to_string(),
            "XML_LIMIT_ATTRIBUTES"
        );

        let boundary_name = "a".repeat(MAX_XML_NAME_BYTES as usize);
        assert!(
            preflight_xml(
                format!("<{boundary_name}/>").as_bytes(),
                &ExecutionControl::default()
            )
            .is_ok()
        );
        let over_name = "a".repeat(MAX_XML_NAME_BYTES as usize + 1);
        assert_eq!(
            preflight_xml(
                format!("<{over_name}/>").as_bytes(),
                &ExecutionControl::default()
            )
            .unwrap_err()
            .to_string(),
            "XML_LIMIT_NAME_BYTES"
        );
    }

    #[test]
    fn scaled_resource_limits_use_the_same_boundary_comparison() {
        let mut limits = ResourceLimits {
            max_xml_depth: 2,
            max_xml_attributes_per_element: 2,
            max_xml_name_bytes: 4,
            ..Default::default()
        };
        let control = ExecutionControl::default();
        assert!(preflight_xml_with_limits(b"<root><a/></root>", &control, &limits).is_ok());
        assert_eq!(
            preflight_xml_with_limits(b"<root><a><b/></a></root>", &control, &limits)
                .unwrap_err()
                .to_string(),
            "XML_LIMIT_DEPTH"
        );
        assert!(preflight_xml_with_limits(b"<root a='1' b='2'/>", &control, &limits).is_ok());
        assert_eq!(
            preflight_xml_with_limits(b"<root a='1' b='2' c='3'/>", &control, &limits)
                .unwrap_err()
                .to_string(),
            "XML_LIMIT_ATTRIBUTES"
        );
        assert!(preflight_xml_with_limits(b"<root/>", &control, &limits).is_ok());
        limits.max_xml_name_bytes = 3;
        assert_eq!(
            preflight_xml_with_limits(b"<root/>", &control, &limits)
                .unwrap_err()
                .to_string(),
            "XML_LIMIT_NAME_BYTES"
        );
        println!(
            "RESOURCE_XML_BOUNDARIES_JSON={}",
            serde_json::json!({
                "schemaVersion": 1,
                "cases": [
                    {"id": "xmlDepth", "atLimit": "PASS", "limitPlusOne": "ODF_VALIDATION_RESOURCE_LIMIT"},
                    {"id": "xmlAttributes", "atLimit": "PASS", "limitPlusOne": "ODF_VALIDATION_RESOURCE_LIMIT"},
                    {"id": "xmlNameBytes", "atLimit": "PASS", "limitPlusOne": "ODF_VALIDATION_RESOURCE_LIMIT"},
                ]
            })
        );
    }

    #[test]
    fn invalid_targets_all_fail_closed() {
        let missing = document("原文").replace("p2-target", "other");
        assert_eq!(
            replace_bookmark_text(
                missing.as_bytes(),
                &case("原文", "新文"),
                &ExecutionControl::default()
            )
            .unwrap_err()
            .to_string(),
            "TARGET_MISSING"
        );
        let duplicate = document("原文").replace(
            "</text:p>",
            "</text:p><text:p><text:bookmark text:name=\"p2-target\"/>原文</text:p>",
        );
        assert_eq!(
            replace_bookmark_text(
                duplicate.as_bytes(),
                &case("原文", "新文"),
                &ExecutionControl::default()
            )
            .unwrap_err()
            .to_string(),
            "TARGET_DUPLICATE"
        );
        let span = document("<text:span>原文</text:span>");
        assert_eq!(
            replace_bookmark_text(
                span.as_bytes(),
                &case("原文", "新文"),
                &ExecutionControl::default()
            )
            .unwrap_err()
            .to_string(),
            "TARGET_NOT_SIMPLE_TEXT"
        );
        assert_eq!(
            replace_bookmark_text(
                document("原文").as_bytes(),
                &case("別的文字", "新文"),
                &ExecutionControl::default()
            )
            .unwrap_err()
            .to_string(),
            "TARGET_BEFORE_HASH_MISMATCH"
        );
    }

    #[test]
    fn fixed_corpus_fixtures_are_all_precisely_editable() {
        let fixture_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("fixtures/preservation");
        for case_path in fs::read_dir(fixture_root.join("cases")).unwrap() {
            let case_path = case_path.unwrap().path();
            let case: ReplaceTextCase =
                serde_json::from_slice(&fs::read(&case_path).unwrap()).unwrap();
            let source_path = fixture_root.join(&case.source);
            let source = fs::File::open(source_path).unwrap();
            let mut archive = ZipArchive::new(source).unwrap();
            let mut content = Vec::new();
            archive
                .by_name("content.xml")
                .unwrap()
                .read_to_end(&mut content)
                .unwrap();
            let mutation = replace_bookmark_text(&content, &case, &ExecutionControl::default())
                .unwrap_or_else(|error| panic!("{}: {error}", case.source));
            assert_eq!(mutation.report.matches, 1, "{}", case.source);
            assert_eq!(
                mutation.report.after_text_sha256, case.after_text_sha256,
                "{}",
                case.source
            );
        }
    }

    #[test]
    fn fixed_corpus_fixtures_survive_unmodified_serialize_reload() {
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
            let serialization = serialize_xml_tree(&content, &ExecutionControl::default())
                .unwrap_or_else(|error| panic!("{}: {error}", case.source));
            assert_eq!(
                serialization.report.node_count_before,
                serialization.report.node_count_after_reload,
                "{}",
                case.source
            );
        }
    }

    #[test]
    fn fixed_seed_random_corpus_never_panics_and_edits_only_the_right_document() {
        let mut state = 0x6f78_6f64_665f_7032_u64;
        let samples = ["原文", "Cafe\u{301}", "😀", "שלום", "前綴文字"];
        for index in 0..10_000_u64 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let prefix = format!("p{}", state % 997);
            let anchor = format!("target-{}-{}", index, (state >> 16) % 65_521);
            let before = samples[(state as usize) % samples.len()];
            let replacement = format!("新文-{index}");
            let xml = format!(
                r#"<{prefix}:document-content xmlns:{prefix}="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><{prefix}:p><{prefix}:bookmark {prefix}:name="{anchor}"/>{before}</{prefix}:p></{prefix}:document-content>"#
            );
            let dynamic_case = ReplaceTextCase {
                source: "source.odt".to_owned(),
                output: "output.odt".to_owned(),
                part: "content.xml".to_owned(),
                anchor: TextAnchor {
                    kind: "bookmark".to_owned(),
                    name: anchor,
                },
                expected_matches: 1,
                before_text_sha256: sha256(before.as_bytes()),
                replacement_text: replacement.clone(),
                after_text_sha256: sha256(replacement.as_bytes()),
            };
            let mutation =
                replace_bookmark_text(xml.as_bytes(), &dynamic_case, &ExecutionControl::default())
                    .unwrap();
            assert_eq!(mutation.report.matches, 1);
            assert_eq!(
                mutation.report.after_text_sha256,
                dynamic_case.after_text_sha256
            );
        }
    }

    fn with_namespaces(count: usize) -> String {
        let more = (0..count)
            .map(|i| format!(" xmlns:n{i}='u:{i}'"))
            .collect::<String>();
        format!("<a{more}/>")
    }

    /// What the two entry points for any purpose say.
    fn for_any_purpose(xml: &str) -> [std::result::Result<(), String>; 2] {
        [
            preflight_xml(xml.as_bytes(), &ExecutionControl::default())
                .map(drop)
                .map_err(|error| error.to_string()),
            preflight_xml_for_part(xml.as_bytes(), "p", &ExecutionControl::default())
                .map(drop)
                .map_err(|error| error.to_string()),
        ]
    }

    #[test]
    fn the_editing_preflight_is_unchanged() {
        let err = |code: &str| [Err(code.to_owned()), Err(code.to_owned())];
        assert_eq!(for_any_purpose(&with_namespaces(257)), err("XML_MALFORMED"));
        assert_eq!(
            for_any_purpose("<?xml version='1.0' encoding='us-ascii'?><a/>"),
            err("XML_ENCODING_UNSUPPORTED")
        );
        assert_eq!(
            for_any_purpose("<?xml version='1.2'?><a/>"),
            [Ok(()), Ok(())]
        );
        assert_eq!(
            for_any_purpose("<?xml version='1.0' encoding='utf8'?><a/>"),
            [Ok(()), Ok(())]
        );
        for xml in [
            "<?XML version='1.0'?><a/>",
            "<a/><?xml version='1.0'?>",
            "<?xml version='1.0'encoding='UTF-8'?><a/>",
            "<?xml version='1.0' standalone='maybe'?><a/>",
        ] {
            assert_eq!(for_any_purpose(xml), [Ok(()), Ok(())], "{xml}");
        }
    }

    #[test]
    fn only_the_initial_declaration_may_use_the_xml_target() {
        let check = |xml: &str| {
            preflight_xml_for_validation(xml.as_bytes(), "p", &ExecutionControl::default())
        };
        for xml in [
            "<?XML version='1.0'?><a/>",
            "<?xMl?><a/>",
            "<a><?Xml data?></a>",
            "<a/><?xmL?>",
            " <?xml version='1.0'?><a/>",
            "<!--a--><?xml version='1.0'?><a/>",
            "<?p?><?xml version='1.0'?><a/>",
            "<a><?xml version='1.0'?></a>",
            "<a/><?xml version='1.0'?>",
        ] {
            assert_eq!(
                check(xml).unwrap_err().to_string(),
                "XML_MALFORMED",
                "{xml}"
            );
        }
        for xml in [
            "\u{feff}<?xml version='1.0'?><a/>",
            "<?xml-stylesheet href='a'?><a><?XMLdata?></a><?xmlfoo?>",
            "<!--<?XML?>--><a><![CDATA[<?xml?>]]></a>",
        ] {
            assert!(check(xml).is_ok(), "{xml}");
        }
    }

    #[test]
    fn the_validation_preflight_names_the_limit() {
        let error = preflight_xml_for_validation(
            with_namespaces(257).as_bytes(),
            "p",
            &ExecutionControl::default(),
        )
        .unwrap_err();
        let expected = Diagnostic::error("XML_LIMIT_NAMESPACES")
            .part("p")
            .boundary("xmlNamespacesPerElement", 257, 256);
        assert_eq!(error.diagnostic(), &expected);
        assert!(
            preflight_xml_for_validation(
                with_namespaces(256).as_bytes(),
                "p",
                &ExecutionControl::default()
            )
            .is_ok()
        );
        let error = preflight_xml_for_validation(b"<a></b>", "p", &ExecutionControl::default())
            .unwrap_err();
        assert_eq!(error.to_string(), "XML_MALFORMED");
    }
}
