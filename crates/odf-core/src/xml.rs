use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::limits::{ExecutionControl, ResourceLimits};
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::Instant;
use xot::output::{NoopNormalizer, Output, TokenSerializeParameters};
use xot::{Node, Xot};

/// ADR-0061 §2.2.1 前置 2：第 3 步的參數必須與 `to_string()` 展開後逐欄相同。
/// `to_string()` → `serialize_xml_string(Default::default(), …)`；
/// `output::xml::Parameters::default()` 與 `TokenSerializeParameters::default()`
/// 展開後皆為 `cdata_section_elements=[]`、`unescaped_gt=false`。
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

pub fn preflight_xml_with_limits(
    xml: &[u8],
    control: &ExecutionControl,
    limits: &ResourceLimits,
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
        let event = reader
            .read_event()
            .map_err(|_| part_error("XML_MALFORMED"))?;
        report.event_count += 1;
        match event {
            Event::Decl(declaration) => {
                if let Some(encoding) = declaration.encoding() {
                    let encoding = encoding.map_err(|_| part_error("XML_MALFORMED"))?;
                    let encoding = std::str::from_utf8(encoding.as_ref())
                        .map_err(|_| part_error("XML_ENCODING_UNSUPPORTED"))?;
                    if !encoding.eq_ignore_ascii_case("utf-8")
                        && !encoding.eq_ignore_ascii_case("utf8")
                    {
                        return Err(part_error("XML_ENCODING_UNSUPPORTED"));
                    }
                }
            }
            Event::DocType(_) => return Err(part_error("XML_DTD_FORBIDDEN")),
            Event::Start(start) => {
                depth += 1;
                inspect_start(&reader, &start, depth, &mut report, limits)?;
            }
            Event::Empty(start) => inspect_start(&reader, &start, depth + 1, &mut report, limits)?,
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

fn inspect_start(
    reader: &NsReader<&[u8]>,
    start: &BytesStart<'_>,
    depth: u64,
    report: &mut XmlScanReport,
    limits: &ResourceLimits,
) -> Result<()> {
    let start_name = start.name();
    let raw_name =
        std::str::from_utf8(start_name.as_ref()).map_err(|_| part_error("XML_ILLEGAL_QNAME"))?;
    if !is_qname(raw_name) {
        return Err(part_error("XML_ILLEGAL_QNAME"));
    }
    enforce_limit("XML_LIMIT_DEPTH", "xmlDepth", depth, limits.max_xml_depth)?;
    enforce_limit(
        "XML_LIMIT_NAME_BYTES",
        "xmlNameBytes",
        start.name().as_ref().len() as u64,
        limits.max_xml_name_bytes,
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
        )?;
        enforce_limit(
            "XML_LIMIT_NAME_BYTES",
            "xmlNameBytes",
            attribute.key.as_ref().len() as u64,
            limits.max_xml_name_bytes,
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

fn enforce_limit(code: &str, name: &str, actual: u64, allowed: u64) -> Result<()> {
    if actual > allowed {
        return Err(PackageError::new(
            Diagnostic::error(code)
                .part("content.xml")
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

/// ADR-0061 §2.2：**已解析值保真**的序列化。
///
/// `xot` 的序列化器把空白字元寫成**字面字元**而非字元參照
/// （`entity::serialize_attribute` 只處理 `& < ' "`、`serialize_text` 只處理 `& < >`）。
/// 依 XML 1.0 §3.3.3（屬性值正規化）與 §2.11（行尾處理），字面的
/// `#x9`／`#xA`／`#xD` 在下一次 parse 時會被規範**要求**替換掉
/// ⇒ 一次 round-trip 就使值改變。本函式修正之。
///
/// # 三步式（ADR-0061 §2.2）
///
/// 1. 先呼 `to_string()`。回 `Err` 就原樣往上拋 ⇒ 呼叫端的錯誤映射逐字不變，
///    且**沒有 panic 路徑**。
/// 2. 掃樹偵測：任一屬性值含 `#x9`／`#xA`／`#xD`，或任一文字節點含 `#xD`？
///    **若無 ⇒ 直接回第 1 步的字串，一個 byte 都不動**（構造性質）。
/// 3. 只有偵測到才走 `tokens()` 重建，**同時**覆寫屬性與文字 token。
///
/// # 為什麼第 3 步不會 panic（ADR-0061 §2.2.1）
///
/// `Xot::tokens()` 在 iterator 內對 `render_output()` 做 `.unwrap()`，而
/// `to_string()` 回 `Result`。兩者走**同一個** `gen_outputs` 序列、
/// **同一個** `XmlSerializer` 初始狀態、**同一個** `render_output`；
/// `to_string` 額外的失敗源（`String::from_utf8`、io）皆不可能失敗。
/// 故第 1 步 `Ok` ⇒ 第 3 步每一個 `.unwrap()` 必然成功。
///
/// **這是 `xot =0.31.2` 內部實作的性質，不是公開契約。**
/// 四個前置缺一則蘊含不成立：
/// 1. 樹在兩步之間不得變動——本函式持 `&Xot`，由 borrow checker 保證；
/// 2. 參數一致——第 3 步用 [`TOKEN_PARAMETERS`]，與 `to_string()` 展開值逐欄相同；
/// 3. 同 normalizer（`NoopNormalizer`）；
/// 4. **任何 `xot` 升版必須重驗此蘊含**（ADR-0061 §6 第 4 項）。
///
/// # 不涵蓋的通道（ADR-0061 §2.6）
///
/// `Output::Prefix`（`xmlns:*` 宣告值）在 `xot` 是**零跳脫直寫**的。它不需要處理，
/// **只因為 `xot 0.31.2` 在 parse 時不展開 xmlns 值裡的字元參照**——
/// 該值逐 byte 原樣進出。這同樣是版本敏感的內部行為，由測試釘住。
pub(crate) fn serialize_tree_to_string(
    xot: &Xot,
    document: Node,
) -> std::result::Result<String, xot::Error> {
    // 第 1 步：可失敗的序列化。這一步同時是第 3 步的 panic-free gate。
    let rendered = xot.to_string(document)?;

    // 第 2 步：偵測。掃**樹**而非輸出字串——字面 `\t`／`\n` 在文字內容是合法且
    // 應保留、在屬性值是缺陷，位置盲的字串掃描分不出來（ADR-0061 §2.2、裁決 B-4）。
    if !tree_needs_character_references(xot, document) {
        return Ok(rendered);
    }

    // 第 3 步：token 後編輯。**不從 raw value 重組**——只在已渲染的 token 文字內
    // 替換目標字元，使「替換不存在的字元」是 identity（ADR-0061 §2.2.2）。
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

/// 屬性 token 的形狀是 `fullname="escaped-value"`。**只替換第一個 `="` 之後**——
/// XML Name 不可含 `=`、`"` 或空白，此舉是對**程式建構的名字**的縱深防禦
/// （ADR-0061 §2.2.2）。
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

/// ADR-0061 §1.2 的矩陣：屬性值查三個字元、文字節點只查 `#xD`。
/// comment／PI 不查——字元參照在其中不被辨識，字面 `#xD` 在 parse 前已被 §2.11 消滅。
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

    // ---- ADR-0061：已解析值的保真 ----

    /// 走 helper 序列化一份 XML，回傳輸出字串。
    fn adr0061_roundtrip(source: &str) -> String {
        let mut xot = Xot::new();
        let document = xot.parse(source).expect("parse");
        serialize_tree_to_string(&xot, document).expect("serialize")
    }

    /// 讀出 `t:v` 屬性在 parse 之後的**值**（非拼法）。
    fn adr0061_attribute_value(xml: &str) -> String {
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

    fn adr0061_text_value(xml: &str) -> String {
        let mut xot = Xot::new();
        let document = xot.parse(xml).expect("parse");
        xot.descendants(document)
            .filter_map(|node| xot.text(node).map(|t| t.get().to_owned()))
            .collect()
    }

    /// `T1`／`T1b`：屬性值的三個字元經 round-trip 後值逐字保住。
    #[test]
    fn adr0061_屬性值的空白字元參照保住原值() {
        for (reference, expected) in [("&#9;", '\t'), ("&#10;", '\n'), ("&#13;", '\r')] {
            let source = format!(r#"<r xmlns:t="urn:t" t:v="a{reference}b"/>"#);
            let output = adr0061_roundtrip(&source);
            assert!(
                output.contains(reference),
                "輸出必須保留 {reference}，實得 {output:?}"
            );
            assert_eq!(
                adr0061_attribute_value(&output),
                format!("a{expected}b"),
                "round-trip 後的值必須與輸入相同"
            );
        }
    }

    /// `T1c`：**文字內容**的 `&#13;` 同樣保住。
    #[test]
    fn adr0061_文字內容的cr參照保住原值() {
        let source = r#"<r xmlns:t="urn:t">a&#13;b</r>"#;
        let output = adr0061_roundtrip(source);
        assert!(output.contains("&#13;"), "實得 {output:?}");
        assert_eq!(adr0061_text_value(&output), "a\rb");
    }

    /// `T1d`：**對照**——文字內容的 `&#9;`／`&#10;` 本來就保得住，
    /// 故跳脫集合逐位置不同不是任意的（ADR-0061 §1.2 的矩陣）。
    #[test]
    fn adr0061_文字內容的tab與lf不需跳脫() {
        for (reference, expected) in [("&#9;", '\t'), ("&#10;", '\n')] {
            let source = format!(r#"<r xmlns:t="urn:t">a{reference}b</r>"#);
            let output = adr0061_roundtrip(&source);
            assert_eq!(adr0061_text_value(&output), format!("a{expected}b"));
        }
    }

    /// `T2`：`serialize(parse(out)) == out`（現行實作為 false）。
    #[test]
    fn adr0061_對受影響文件成為fixed_point() {
        let source = r#"<r xmlns:t="urn:t" t:v="a&#10;b">c&#13;d</r>"#;
        let once = adr0061_roundtrip(source);
        let twice = adr0061_roundtrip(&once);
        assert_eq!(once, twice, "第二次序列化必須逐 byte 相同");
    }

    /// `T2b`：多節點／mixed content——**全部**出現處都要處理，擋「只改第一個」。
    #[test]
    fn adr0061_多節點與mixed_content全部處理() {
        let source = concat!(
            r#"<r xmlns:t="urn:t" t:v="a&#10;b">"#,
            r#"x&#13;y<c t:v="p&#9;q">z&#13;w</c>tail&#13;"#,
            r#"</r>"#
        );
        let output = adr0061_roundtrip(source);
        assert_eq!(output.matches("&#13;").count(), 3, "三處 CR：{output:?}");
        assert_eq!(output.matches("&#10;").count(), 1, "{output:?}");
        assert_eq!(output.matches("&#9;").count(), 1, "{output:?}");
        assert!(!output.contains('\r'), "不得留下字面 CR：{output:?}");
    }

    /// `T5`：**error-path**——缺 prefix 的樹必須回 `Err`，**不 panic**
    /// （ADR-0061 §2.2.1：第 1 步的 gate；擋「error 變 panic」的半套實作）。
    #[test]
    fn adr0061_缺prefix的樹回err而非panic() {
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
            "缺 prefix 必須回 Err"
        );
    }

    /// `S2`：**property differential**——只要屬性不含 TAB/LF/CR 且文字不含 CR，
    /// helper 的輸出必須與 `xot.to_string()` **逐 byte 相同**。
    /// 這把 `S1` 的有限樣本升為性質（ADR-0061 §5.2）。
    #[test]
    fn adr0061_無目標字元時與to_string逐byte相同() {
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
            assert_eq!(helper, baseline, "來源 {source:?} 不得產生任何 byte 差異");
        }
    }

    /// `S5`：**ADR-0061 §2.6 的承重前提**——`xot` 不展開 `xmlns:*` 值裡的字元參照。
    ///
    /// 偵測器只掃屬性值與文字節點；`Output::Prefix` 是零跳脫直寫的第三個通道。
    /// 它不需要處理**只因為**這個前提成立。**xot 升版必須重跑本測試。**
    #[test]
    fn adr0061_xmlns宣告值的字元參照不被展開() {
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
            "xmlns 值必須是未展開的原拼法，實得 {stored:?}"
        );
        let output = serialize_tree_to_string(&xot, document).expect("serialize");
        assert!(
            output.contains(r#"xmlns:p="urn:x&#10;y""#),
            "xmlns 值必須逐 byte 原樣回吐：{output:?}"
        );
    }

    /// `S3`：**結構性**——production source 內除本檔的中央 helper 外，
    /// 不得有第二處直呼 `Xot::to_string()`。
    ///
    /// 本缺陷之所以有六份，正是因為那兩行被複製了六次；不釘住它，
    /// 下一個新增的序列化點會再複製一次（ADR-0061 §2.4）。
    /// **限定 production source**——`experiments/` 內的封存 probe 另有直呼，
    /// 不在本斷言範圍（證據不可覆寫）。
    #[test]
    fn adr0061_production內只有一處直呼to_string() {
        let source_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders = Vec::new();
        let mut stack = vec![source_root.clone()];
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
                // 只掃 production 區段：`#[cfg(test)]` 之後的測試模組不算
                // （測試會刻意直呼 `to_string()` 當基準——`S2` 就是）。
                let production = text.split("\n#[cfg(test)]").next().unwrap_or(&text);
                for (index, line) in production.lines().enumerate() {
                    if !line.contains(".to_string(") {
                        continue;
                    }
                    // `to_string(<expr>)` 帶引數者才是 Xot 的序列化；
                    // `x.to_string()` 是 Display，不算。
                    let Some(rest) = line.split(".to_string(").nth(1) else {
                        continue;
                    };
                    if rest.starts_with(')') {
                        continue;
                    }
                    let relative = entry.strip_prefix(&source_root).unwrap_or(&entry);
                    offenders.push(format!("{}:{}", relative.display(), index + 1));
                }
            }
        }
        assert_eq!(
            offenders.len(),
            1,
            "production 只應有中央 helper 一處直呼，實得 {offenders:?}"
        );
        assert!(
            offenders[0].starts_with("xml.rs:"),
            "唯一的直呼必須在 xml.rs 的 helper 內，實得 {offenders:?}"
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
    fn xml_以expanded_qname定位並只改單一文字() {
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
    fn xml_named_frame唯一簡單target可改且錯誤形狀fail_closed() {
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
    fn xml_文字看似markup仍拒絕而非當raw_xml() {
        let error = replace_bookmark_text(
            document("原文").as_bytes(),
            &case("原文", "<text:span>錯誤</text:span>"),
            &ExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "REPLACEMENT_TEXT_INVALID");
    }

    #[test]
    fn xml_security_dtd與外部輸入先於tree拒絕() {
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
    fn xml_security_未綁prefix與expanded_attribute重複拒絕() {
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
    fn xml_security_非法qname字元與encoding固定拒絕() {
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
    fn xml_security_深度邊界256接受而257拒絕() {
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
    fn xml_resource_attribute與name邊界() {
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
    fn xml_resource_縮放profile仍使用相同boundary比較() {
        let mut limits = ResourceLimits::default();
        limits.max_xml_depth = 2;
        limits.max_xml_attributes_per_element = 2;
        limits.max_xml_name_bytes = 4;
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
            "P3_RESOURCE_XML_BOUNDARIES_JSON={}",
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
    fn xml_錯誤target全部fail_closed() {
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
    fn xml_固定phase2_fixtures全數可精確修改() {
        let fixture_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("fixtures/phase2");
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
    fn xml_固定phase2_fixtures全數可未修改serialize_reload() {
        let fixture_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("fixtures/phase2");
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
    fn xml_security_fixed_seed一萬組不panic且只改正確document() {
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
}
