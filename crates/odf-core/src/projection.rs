//! ADR-0023：computed-style 投影（graduation 自 EXP-P7-001／002）。
//!
//! 唯讀。把 ODT 的 `content.xml`＋`styles.xml` 投影為「有序節點大綱
//! ＋每節點攤平的 computed style ＋每屬性 provenance」。樣式解析順序以
//! `experiments/EXP-P7-001-style-projection/experiment.md` §1.3 的登錄規則
//! 為準：節點指定樣式 → `style:parent-style-name` 鏈 → family
//! `style:default-style`；鏈上較近者覆蓋較遠者。
//!
//! 位址與樣式名的型別約束見 ADR-0023 §2.3.2：兩者必須是消費端
//! （`style_operations`）可接受的形態，不符即 fail closed。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use xot::{Node, Xot};

use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::limits::ExecutionControl;
use crate::xml::preflight_xml;

const OFFICE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const STYLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:style:1.0";
const TEXT_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";
const TABLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:table:1.0";
const DRAW_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0";

/// 摘錄長度上限（字元數，非 bytes）。`EXP-P7-001` §1.3 登錄值。
const EXCERPT_CHARS: usize = 80;
/// 位址深度上限，對齊 request schema 的 `paragraphPath`（0..=15 個 `/`）。
const MAX_ADDRESS_DEPTH: usize = 16;
/// 位址每段數值上限，對齊 `paragraphPath` 的 `[0-9]{1,4}`。
const MAX_ADDRESS_SEGMENT: usize = 9999;
/// 樣式鏈長度上限，對齊 response schema 的 `level` 上界。
const MAX_CHAIN_LEVEL: usize = 64;

fn projection_error(code: &str) -> PackageError {
    PackageError::new(Diagnostic::error(code))
}

/// ODF 標準 namespace → canonical prefix。與 `EXP-P7-002` probe 同表。
///
/// 表外的 namespace（例如 LibreOffice 的 `loext`／`officeooo` 擴充）**無法**
/// 產生消費端可接受的 property key，其屬性會被跳過並計入
/// [`ProjectionStats::skipped_unmapped_properties`]——跳過但可見，不靜默。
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

/// 樣式名是否為 response schema `semanticName` 可接受者（ADR-0023 §2.3.2）。
///
/// 與 request schema 的 pattern 等價：非控制字元，且不含 `/:@*[]<>"'\`。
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

/// 單一 computed style 屬性與其 provenance。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComputedStyleProperty {
    /// 形如 `style:paragraph-properties/fo:text-align`。
    pub property_key: String,
    pub value: String,
    /// 提供該值的樣式名；default-style 層為 `default-style:<family>`。
    pub style: String,
    /// `content.xml` 或 `styles.xml`。
    pub file: String,
    /// 鏈上層級，0 為節點自身指定的樣式。
    pub level: usize,
    /// `style` 或 `default-style`。
    pub origin: String,
}

/// 投影中的一個節點。`frame`／`table` 為結構標記，無樣式。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectionNode {
    /// element-index path，與 `paragraph-path` 同一位址空間。
    pub address: String,
    /// `paragraph`／`heading`／`span`／`frame`／`table`。
    pub kind: String,
    pub excerpt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outline_level: Option<String>,
    pub style_name: Option<String>,
    /// 依 `property_key` 字典序排序（決定性）。
    pub computed_properties: Vec<ComputedStyleProperty>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectionStats {
    pub node_count: usize,
    pub auto_content_styles: usize,
    pub common_styles: usize,
    pub default_styles: usize,
    pub skipped_master_styles: usize,
    /// 鏈上指向但未定義的樣式名（字典序、去重）。
    pub unresolved_style_refs: Vec<String>,
    pub style_cycles: usize,
    /// namespace 不在 canonical 表內而被跳過的屬性數（見 [`canonical_prefix`]）。
    pub skipped_unmapped_properties: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentProjection {
    pub nodes: Vec<ProjectionNode>,
    pub stats: ProjectionStats,
}

#[derive(Debug, Clone)]
struct StyleDef {
    file: &'static str,
    parent: Option<String>,
    /// (props element canonical name, attribute canonical name, value)。
    properties: Vec<(String, String, String)>,
    /// 本樣式定義中 namespace 無法映射而略過的屬性數。
    skipped: usize,
}

#[derive(Debug, Default)]
struct StyleDb {
    auto_content: BTreeMap<(String, String), StyleDef>,
    common: BTreeMap<(String, String), StyleDef>,
    defaults: BTreeMap<String, StyleDef>,
    skipped_master_styles: usize,
}

struct ChainLevel {
    style: String,
    file: &'static str,
    origin: &'static str,
    properties: Vec<(String, String, String)>,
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

fn find_descendant(xot: &Xot, root: Node, namespace: &str, local: &str) -> Option<Node> {
    xot.descendants(root)
        .find(|node| is_element(xot, *node, namespace, local))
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

/// 讀取一個 `style:style`／`style:default-style` 的 `*-properties` 子元素屬性。
fn read_style_def(xot: &Xot, node: Node, file: &'static str) -> StyleDef {
    let mut properties = Vec::new();
    let mut skipped = 0usize;
    for child in element_children(xot, node) {
        let Some((child_namespace, child_local)) = element_name(xot, child) else {
            continue;
        };
        if !child_local.ends_with("-properties") {
            continue;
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
        properties,
        skipped,
    }
}

/// 走訪一份 part，把樣式定義分類進 [`StyleDb`]。
///
/// bucket 語意同 `EXP-P7-002` probe：`office:styles` 內為 common、
/// `office:automatic-styles` 內為 automatic（僅採 `content.xml` 者）、
/// `office:master-styles` 整棵略過並計數。
fn collect_styles(xot: &Xot, root: Node, file: &'static str, db: &mut StyleDb) {
    fn walk(xot: &Xot, node: Node, file: &'static str, db: &mut StyleDb, bucket: u8) {
        let Some((namespace, local)) = element_name(xot, node) else {
            // document node 等非 element：不分類，但要往下走。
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
                // `styles.xml` 的 `office:automatic-styles`（page layout 相關）
                // **不在登錄範圍**——automatic style 的 scope 即其所在 part
                // （ADR-0030 §2.3.2）。
                //
                // 這條性質承載 ADR-0032 §2.4.6 的「第 6 款（跨 part 使用者）
                // 結構上恆假」：若此處放寬，那條前置條件就不再恆假，而它
                // **並未實作為執行期檢查**。由
                // `adr0032_styles內的同名automatic_style不參與content的鏈解析`
                // 釘住。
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

/// 自節點指定樣式沿 parent 鏈解析，最後接上 family default-style。
fn resolve_chain(
    db: &StyleDb,
    family: &str,
    start: Option<&str>,
    stats: &mut ChainStats,
) -> Result<Vec<ChainLevel>> {
    let mut chain = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut current = start.map(str::to_owned);
    while let Some(name) = current {
        if !seen.insert(name.clone()) {
            stats.cycles += 1;
            break;
        }
        if chain.len() >= MAX_CHAIN_LEVEL {
            return Err(projection_error("PROJECTION_STYLE_CHAIN_TOO_DEEP"));
        }
        let key = (family.to_owned(), name.clone());
        match db.auto_content.get(&key).or_else(|| db.common.get(&key)) {
            Some(def) => {
                chain.push(ChainLevel {
                    style: name,
                    file: def.file,
                    origin: "style",
                    properties: def.properties.clone(),
                });
                current = def.parent.clone();
            }
            None => {
                stats.unresolved.insert(name);
                break;
            }
        }
    }
    if let Some(def) = db.defaults.get(family) {
        if chain.len() >= MAX_CHAIN_LEVEL {
            return Err(projection_error("PROJECTION_STYLE_CHAIN_TOO_DEEP"));
        }
        chain.push(ChainLevel {
            style: format!("default-style:{family}"),
            file: def.file,
            origin: "default-style",
            properties: def.properties.clone(),
        });
    }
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

/// 一個投影節點的樣式引用：讀哪個屬性、算哪個 family。
///
/// ADR-0035 §2.2：`family` 是 `&'static str` 而非 `Option`，
/// 因此 `project_node()` **無條件**取得 family，型別上不存在「沒有 family」
/// 這個狀態。
pub struct StyleRef {
    /// `(namespace, local)`。
    pub attr: (&'static str, &'static str),
    pub family: &'static str,
    /// provenance 用；本版全為 `"primary"`。
    pub role: &'static str,
}

/// 投影節點的規格：一列一個 kind。
///
/// ADR-0035 §2.1：**這是「投影讀什麼」的唯一事實來源**，取代原本三個以字串
/// `kind` 為鍵的平行 match（`node_kind()`／`node_family()`／
/// `style_reference_attribute()`）。原表示法的失效方式已實測：在 `node_kind()`
/// 加一個 kind 而不動 `node_family()`，全部 248 個測試通過（含當時宣稱釘住
/// 該不變量的測試），因為 `NODE_KINDS` 是不被任何正式程式碼消費的手寫鏡像。
pub struct NodeSpec {
    /// `(namespace, local)`。
    pub element: (&'static str, &'static str),
    pub kind: &'static str,
    /// 主樣式引用。**存在性由型別保證**——這正是 ADR-0034 §2.6 的不變量
    /// 從「靠一個擋不住的測試」變成構造性質的地方。
    pub primary: StyleRef,
    /// 其餘樣式引用。ADR-0035 §2.3：形狀先立，**本版恆為空**
    /// （`adr0035_本版每列只有主引用` 強制）。長度 > 0 需要先回答
    /// §2.3 列出的三個問題（相同 `propertyKey` 誰勝出、`computedProperties[]`
    /// 如何表達來自哪一個 ref、以及該變更會改動既有 `project` 回應內容）。
    pub secondary: &'static [StyleRef],
}

impl NodeSpec {
    /// 本列的全部樣式引用（主 ＋ 其餘），供 ADR-0035 §2.5 `node-ref` 類的
    /// 機械比對使用。
    pub fn refs(&self) -> impl Iterator<Item = &StyleRef> {
        std::iter::once(&self.primary).chain(self.secondary)
    }
}

/// ADR-0035 §2.1 的 6 列，**ADR-0091 §2.1 補 `table:table-row`／
/// `table:table-column` 兩列後為 8 列**。與 ADR-0034 的三個 match 行為逐項相同。
///
/// 補入的兩列與既有六列**形式相同**（主引用、無次引用），計算樣式沿用現行機制：
/// `read_style_def()` 不列舉屬性元素名，`style:table-row-properties`／
/// `style:table-column-properties` 已可表示；`resolve_chain()` 以 `(family, name)`
/// 查自動樣式再查共用樣式，尾接 `default-style:{family}`。
/// **沒有新增任何解析程式碼路徑**（ADR-0091 §2.1）。
///
/// **`table:covered-table-cell` 不在此列**（ADR-0034 §2.3：被合併覆蓋的位置，
/// 其樣式不參與呈現；ADR-0091 §2.12 明文不改）。
/// **`loext:table-row`／`loext:table-column` 亦不在此列**——它們不是 `table:`
/// 元素，走訪時佔索引而不發節點（ADR-0091 §2.8）。
pub const NODE_SPECS: &[NodeSpec] = &[
    NodeSpec {
        element: (TEXT_NAMESPACE, "p"),
        kind: "paragraph",
        primary: StyleRef {
            attr: (TEXT_NAMESPACE, "style-name"),
            family: "paragraph",
            role: "primary",
        },
        secondary: &[],
    },
    NodeSpec {
        element: (TEXT_NAMESPACE, "h"),
        kind: "heading",
        primary: StyleRef {
            attr: (TEXT_NAMESPACE, "style-name"),
            family: "paragraph",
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
    // ADR-0091 §2.1：以下兩列。位址沿用 `elementPath`（§2.2），
    // 帶 `table:number-columns-repeated="N"` 的表欄元素是**一個**節點，
    // 其計算樣式對它代表的每一欄都成立（§2.4）。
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

/// ADR-0065 §3.1：`content.xml` 側**被視為樣式引用**的三元組
/// （`NodeRef ∪ Chain ∪ KnownUnread`）。
///
/// **`NotAReference` 三列刻意不在內**——那些值可能與樣式名重合但屬不同識別空間
/// （ADR-0065 §3.1 說明為何排除；理由是「多抓到的全是無害顯現」，
/// **不是**「計入會偽陽性」）。
///
/// 由 `adr0065_引用載體集合恰為content側三類` 釘住：分類表日後變動時，
/// 本函數與 ADR-0065 §2.4.2 的聯合覆蓋定理不得靜默分叉。
pub(crate) fn content_reference_carriers()
-> BTreeSet<(&'static str, &'static str, &'static str, &'static str)> {
    STYLE_REFERENCE_SOURCES
        .iter()
        .filter(|source| {
            source.part == CONTENT
                && matches!(
                    source.class,
                    RefClass::NodeRef | RefClass::Chain | RefClass::KnownUnread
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

/// 該元素的投影規格；不產生節點者回 `None`。
fn node_spec(namespace: &str, local: &str) -> Option<&'static NodeSpec> {
    NODE_SPECS
        .iter()
        .find(|spec| spec.element == (namespace, local))
}

/// 樣式引用來源的分類（ADR-0035 §2.5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefClass {
    /// 投影讀取，作為節點的樣式引用。**逐項等於 [`NODE_SPECS`] 的 refs**。
    NodeRef,
    /// 由 `resolve_chain()` 處理的繼承來源，不是節點引用。
    Chain,
    /// **已知**是樣式引用，本版**刻意不讀**。
    KnownUnread,
    /// 值可能與樣式名重合，但屬不同識別空間。
    NotAReference,
}

/// 一個已分類的 (part, 元素, 屬性) 三元組。
pub struct RefSource {
    /// `"content.xml"` 或 `"styles.xml"`。
    pub part: &'static str,
    /// 元素 `(namespace, local)`。
    pub element: (&'static str, &'static str),
    /// 屬性 `(namespace, local)`。
    pub attribute: (&'static str, &'static str),
    pub class: RefClass,
}

const LOEXT_NAMESPACE: &str =
    "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0";
const FO_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0";
const NUMBER_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:datastyle:1.0";
const PRESENTATION_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:presentation:1.0";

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

/// ADR-0035 §2.5 的**凍結分類表**：所有「其值可能是樣式名」的三元組。
///
/// 掃描時任一未列於此的三元組即拒絕整份投影
/// （`PROJECTION_UNCLASSIFIED_STYLE_REFERENCE`）——把「未知的引用」從
/// **靜默忽略**改為 **fail closed**。
///
/// 以 corpus lock `2026-08-07.1` 的 10 份文件實測建立，經兩次複驗補列後
/// 定案為 55 個三元組（ADR-0035 §2.5.2 補 3、§2.5.3 再補 8）；
/// **ADR-0082 §2.1 補 31 列使表在 part 交換下封閉（86）；ADR-0083 §2.2 補 74 列**
/// **（規範導出）、§2.3 補 12 列（`loext:*`，依裁決），現為 172 個三元組**。
/// 計數由 `adr0035_分類表無重複三元組` 釘住——本註解**先前寫 47**，
/// 那是 §2.5.3 之前的中間值。
/// **該 0 觸發率不可外推**（corpus 10 份、9/10 出自 MODA 工具鏈）。
///
/// **表以 part 為鍵，且該鍵化不再有缺口**：每一列的 part 孿生列必在表中
/// （`adr0082_分類表在part交換下封閉`），孿生列的 class 由 ADR-0082 §2.2 的
/// 全函式決定（`adr0082_孿生列的class遵守全函式`），且補列未引入任何新的
/// (元素, 屬性) 對（`adr0082_對稱補列未引入新的元素屬性對`）。
pub const STYLE_REFERENCE_SOURCES: &[RefSource] = &[
    // --- node-ref（8，等於 NODE_SPECS）---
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
    // ADR-0091 §2.6：以下兩列由 `KnownUnread` 翻為 `NodeRef`。
    // 其 `styles.xml` 孿生列**維持 `KnownUnread`**（ADR-0082 §2.2 的全函式
    // `NodeRef ↦ KnownUnread`），故本次翻面不動閘門母域的基數（63），
    // 只把其中兩列自「無 family 標註」移入「可判定」（57 → 55、6 → 8）。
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
        (DRAW_NAMESPACE, "frame"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::NodeRef
    ),
    // --- chain（2 個三元組）---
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
    // --- known-unread：不投影該元素（ADR-0034 §2.3／§2.10）---
    // `table:table-row`／`table:table-column` 的 content 側原在此，
    // ADR-0091 §2.6 起移入上方的 node-ref 區段。
    ref_source!(
        CONTENT,
        (TABLE_NAMESPACE, "covered-table-cell"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    // --- known-unread：LO 擴充命名空間，驗證行為未決（ADR-0024 §7／ADR-0038）---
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
    // --- known-unread：該元素無 kind（未評估）---
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "custom-shape"),
        (DRAW_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "custom-shape"),
        (DRAW_NAMESPACE, "text-style-name"),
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
    // --- known-unread：節點的第二個引用（§2.3：本版 refs 長度為 1）---
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "frame"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::KnownUnread
    ),
    // --- known-unread：索引／目錄樣板（無 kind）---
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
    // --- known-unread：清單層級樣式（無 kind）---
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
    // --- known-unread：list style 的解析未實作（ADR-0035 §2.5.2 複驗補入）---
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
    // --- known-unread：清單型引用屬性與條件樣式對應（ADR-0030 §2.3）---
    // ADR-0030 把「清單型引用屬性」立為一個**已知危險類別**：
    // `text:class-names="Standard P42"` 的整值不等於 `P42`，故整值比對會把
    // `P42` 判為未使用。修復操作的 token 化掃描看得到它，**投影看不到**
    // （`projection.rs` 全檔無 `class-names`），這正是該 ADR 必須以散文
    // 推理承接的盲點。列於此使它成為可觸發的事實。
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
    // --- known-unread：styles.xml 內容不投影（part scope，ADR-0030 §2.3.2）---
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
    // --- known-unread：master／page-layout 圖（形狀與 resolve_chain() 不同）---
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
    // --- known-unread：樣式圖的其他邊（非繼承）---
    ref_source!(
        STYLES,
        (STYLE_NAMESPACE, "style"),
        (STYLE_NAMESPACE, "next-style-name"),
        RefClass::KnownUnread
    ),
    // --- not-a-reference（3）---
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
    // --- ADR-0082 §2.1：part 對稱補列（31）---
    // 每一列的 (元素, 屬性) 皆等於某既有列，只有 `part` 不同。
    // class 由 ADR-0082 §2.2 的全函式決定：同 class，唯 `NodeRef` 的
    // `styles.xml` 側孿生降為 `KnownUnread`——投影的節點走訪只在
    // `content.xml`，由 `adr0035_node_ref類逐項等於規格表` 末段釘住。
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
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "frame"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::KnownUnread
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
    // content 側為 `NodeRef`；本側降 `KnownUnread`（ADR-0082 §2.2）。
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
    // content 側為 `NodeRef`；本側降 `KnownUnread`（ADR-0082 §2.2）。
    ref_source!(
        STYLES,
        (TABLE_NAMESPACE, "table"),
        (TABLE_NAMESPACE, "style-name"),
        RefClass::KnownUnread
    ),
    // content 側為 `NodeRef`；本側降 `KnownUnread`（ADR-0082 §2.2）。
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
    // --- ADR-0083 §2.2：規範導出的補列（74） ---
    ref_source!(
        CONTENT,
        (DRAW_NAMESPACE, "connector"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "connector"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::KnownUnread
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
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "line"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::KnownUnread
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
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "polyline"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::KnownUnread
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
        RefClass::KnownUnread
    ),
    ref_source!(
        STYLES,
        (DRAW_NAMESPACE, "rect"),
        (DRAW_NAMESPACE, "text-style-name"),
        RefClass::KnownUnread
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
    // --- ADR-0083 §2.3：`loext:*` 定位，依裁決（12） ---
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
];

/// ADR-0066 §3.2.1：該屬性在釘選 schema 中的值形狀是否為**清單**。
///
/// 真值來源是釘選 RelaxNG 的屬性型別：`styleNameRefs` 定義為
/// `rng:list` of `NCName`（⇒ 空白切分為多個引用），`styleNameRef` 定義為
/// 單一 `NCName` 或空（⇒ **整值**即一個引用，`"A B"` 是一個不合規的名稱，
/// 不是兩個引用）。ADR-0066 §2.1／§2.3：在單值位置切 token 會造出幽靈引用，
/// 那正是修訂 1／2 被否證的機理。
///
/// 三份釘選 schema（1.2／1.3／1.4）的 `styleNameRefs` 屬性集合**完全相同**，
/// 恰為下列四個；由 `adr0066_list_valued恰為釘選schema的style_name_refs屬性`
/// **動態解析三份 schema** 斷言，不是手抄清單。
///
/// **無 OASIS 型別者（含 `loext:*` 擴充屬性）一律取整值**——那是 ADR-0066
/// §3.2.1 的明文裁定，不是 schema 推論（ADR-0066 §6 第 9 項）。
pub(crate) const fn list_valued(attribute: (&str, &str)) -> bool {
    // `const fn` 內不能用 `matches!` 比對 `&str`，逐項展開。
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

/// ADR-0066 §3.2.4：一個已分類位置**可能指涉**哪些 family 的 automatic style。
///
/// - `Some(families)` ＝ 由**既有資產**判定：[`NODE_SPECS`] 的 `StyleRef.family`
///   直接攜帶該位置算哪個 family。這涵蓋 `RefClass::NodeRef` 的 6 個位置
///   （ADR-0035 §2.5 的 `node-ref` 類**逐項等於** `NODE_SPECS` 的 refs）。
/// - `None` ＝ **無現成真值來源**。`RefClass::Chain`（1）與
///   `RefClass::KnownUnread`（**ADR-0083 補列後為 56**；ADR-0082 補列後 33、其前 28）
///   兩類在分類表中**不攜帶 family 標註**，
///   本 repo 也沒有別的資產可導出它。依 ADR-0066 §3.2.4 一律
///   **fail-closed**：視為可指涉任何 family。
///
/// **fail-closed 的方向**：對第 9 款這道拒絕型閘門，`None` ⇒ 多計入 ⇒ 多拒。
/// ADR-0066 §2.2 已寫明「多拒 ＝ 安全」為假，故這是**保守而非正確**——
/// 正解是讓分類表攜帶 family，那要動 ADR-0035（ADR-0066 §6 第 13 項）。
///
/// 由 `adr0066_family可指涉性對照涵蓋閘門域且與node_specs一致` 釘住
/// （量詞取 content 側閘門域全部 **63** 列；ADR-0082 補列後 40、其前 35）。
pub(crate) fn referenceable_families(
    element: (&str, &str),
    attribute: (&str, &str),
) -> Option<&'static [&'static str]> {
    let spec = NODE_SPECS.iter().find(|spec| spec.element == element)?;
    spec.refs()
        .find(|style_ref| style_ref.attr == attribute)
        .map(|style_ref| std::slice::from_ref(&style_ref.family))
}

/// ADR-0066 §3.2.4 的過濾述詞：該位置是否可能指涉 `family` 的 automatic style。
///
/// 無法判定者回 `true`（fail-closed，見 [`referenceable_families`]）。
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

/// ADR-0066 §3.2.4／§3.2.1 的閘門位置表：content 側
/// `NodeRef ∪ Chain ∪ KnownUnread` 中**可指涉 `family`** 者，
/// 附各自的值形狀。
///
/// 回的是 `((元素 ns, 元素 local), (屬性 ns, 屬性 local), 是否清單值)`。
/// 呼叫端以此做**單次**走訪的查表（ADR-0066 §3.2.5）。
pub(crate) fn gate_positions(
    family: &str,
) -> BTreeSet<(
    (&'static str, &'static str),
    (&'static str, &'static str),
    bool,
)> {
    STYLE_REFERENCE_SOURCES
        .iter()
        .filter(|source| {
            source.part == CONTENT
                && matches!(
                    source.class,
                    RefClass::NodeRef | RefClass::Chain | RefClass::KnownUnread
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

/// 宣告樣式名的元素——`style:name` 在這些元素上是**宣告**，不是引用。
///
/// ADR-0035 §2.5.2：取廣義（含 list style 與 `number:*` 資料樣式）。取窄義
/// （只認 `style:style`）會使指向 list style 的引用比對不到任何名字、整批不可見，
/// 而那正是原分類表漏掉三個三元組的成因。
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

pub(crate) fn classify_reference(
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

/// ADR-0035 §2.5 的掃描：未分類的樣式引用即拒絕整份投影。
///
/// **`style:name` 本身不是候選**——依 ODF 定義它恆為樣式自身的名稱宣告、
/// 永不為引用，且它正是 `names` 的來源。不排除的話全部宣告站點（本 corpus
/// 逾 13,000 處）都會成為「未分類引用」。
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
                continue; // 宣告站點，非引用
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
            // §2.5.1：多個未分類三元組時取字典序最小者一則，使拒絕為決定性。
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

/// 以 canonical prefix 表示的 QName；prefix 表外的 namespace 保留完整 URI，
/// 因為那正是我們要指名的東西。
fn qualified(namespace: &str, local: &str) -> String {
    match canonical_prefix(namespace) {
        Some(prefix) => format!("{prefix}:{local}"),
        None if namespace == LOEXT_NAMESPACE => format!("loext:{local}"),
        None if namespace.is_empty() => local.to_owned(),
        None => format!("{{{namespace}}}{local}"),
    }
}

struct Walker<'a> {
    xot: &'a Xot,
    db: &'a StyleDb,
    control: &'a ExecutionControl,
    chain_stats: ChainStats,
    skipped_unmapped: usize,
    nodes: Vec<ProjectionNode>,
}

impl Walker<'_> {
    fn walk(&mut self, parent: Node, path: &mut Vec<usize>) -> Result<()> {
        for (index, child) in element_children(self.xot, parent).into_iter().enumerate() {
            self.control.check()?;
            path.push(index);
            if let Some((namespace, local)) = element_name(self.xot, child)
                && let Some(spec) = node_spec(&namespace, &local)
            {
                let node = self.project_node(child, path, spec)?;
                self.nodes.push(node);
            }
            self.walk(child, path)?;
            path.pop();
        }
        Ok(())
    }

    fn project_node(
        &mut self,
        node: Node,
        path: &[usize],
        spec: &'static NodeSpec,
    ) -> Result<ProjectionNode> {
        let address = format_address(path)?;
        let mut text = String::new();
        collect_text(self.xot, node, &mut text);
        let excerpt: String = text.chars().take(EXCERPT_CHARS).collect();

        let (style_namespace, style_local) = spec.primary.attr;
        let style_name = attribute(self.xot, node, style_namespace, style_local).map(str::to_owned);
        if let Some(name) = style_name.as_deref()
            && !is_semantic_name(name)
        {
            // 無法作為消費端 `expectedStyleName` 的名稱：不產生誤導性位址。
            return Err(projection_error("PROJECTION_STYLE_NAME_UNREPRESENTABLE"));
        }

        // ADR-0035 §2.2：family 由規格表攜帶，此處沒有 `if let Some(family)`
        // 這條分支——「有節點卻沒有 computed 集合」在型別上不可表達。
        let mut computed: BTreeMap<String, ComputedStyleProperty> = BTreeMap::new();
        let chain = resolve_chain(
            self.db,
            spec.primary.family,
            style_name.as_deref(),
            &mut self.chain_stats,
        )?;
        for (level, chain_level) in chain.iter().enumerate() {
            for (props_name, attr_name, value) in &chain_level.properties {
                let key = format!("{props_name}/{attr_name}");
                // 鏈上較近者先寫入即勝出（覆蓋規則）。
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

        Ok(ProjectionNode {
            address,
            kind: spec.kind.to_owned(),
            excerpt,
            outline_level: attribute(self.xot, node, TEXT_NAMESPACE, "outline-level")
                .map(str::to_owned),
            style_name,
            computed_properties: computed.into_values().collect(),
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

/// 投影一份 text family（ODT）文件。
///
/// 只讀不寫。`content_xml` 提供結構與 automatic style，`styles_xml` 提供
/// common style 與 default-style。輸出的節點依文件順序、屬性依 key 字典序，
/// 相同輸入必定產生相同輸出。
/// ADR-0034 §2.4：`table:table-column`／`table:table-row` 可用
/// `table:default-cell-style-name` 為其下儲存格指定預設樣式。那是一條與
/// `resolve_chain()`（純 parent 鏈）形狀不同的繼承來源，本版**不實作**。
///
/// 不實作而**照樣投影**會產生遺漏繼承來源的 computed style，
/// 而 `P-2`／`Q-2` 會以那個錯誤基準通過——故出現即拒絕整個投影。
fn reject_cell_default_styles(xot: &Xot, document: Node) -> Result<()> {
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

pub fn project_text_document(
    content_xml: &[u8],
    styles_xml: &[u8],
    control: &ExecutionControl,
) -> Result<DocumentProjection> {
    let (content_xot, content_document) = parse_part(content_xml, control)?;
    let (styles_xot, styles_document) = parse_part(styles_xml, control)?;
    control.check()?;

    let text_root = find_descendant(&content_xot, content_document, OFFICE_NAMESPACE, "text")
        .ok_or_else(|| projection_error("PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED"))?;

    reject_cell_default_styles(&content_xot, content_document)?;

    // ADR-0035 §2.5：未分類的樣式引用即拒絕整份投影。在建立 StyleDb 之前做，
    // 因為它問的是「這份文件有沒有我們沒處理的引用來源」，與解析結果無關。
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

    let mut db = StyleDb::default();
    collect_styles(&styles_xot, styles_document, "styles.xml", &mut db);
    collect_styles(&content_xot, content_document, "content.xml", &mut db);

    let skipped_unmapped = db
        .auto_content
        .values()
        .chain(db.common.values())
        .chain(db.defaults.values())
        .map(|def| def.skipped)
        .sum();

    let mut walker = Walker {
        xot: &content_xot,
        db: &db,
        control,
        chain_stats: ChainStats::default(),
        skipped_unmapped,
        nodes: Vec::new(),
    };
    let mut path = Vec::new();
    walker.walk(text_root, &mut path)?;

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
        // ADR-0034 的 fixture 位於 `fixtures/p7/projection/`，其餘在 corpus。
        let directory = if name.starts_with("P7-PROJ-") {
            "fixtures/p7/projection"
        } else {
            "fixtures/p7/corpus"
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
        "P7-ODT-AUTOMATIC.odt",
        "P7-ODT-CONVERTED-LIKE.odt",
        "P7-ODT-STYLE-CHAIN.odt",
    ];

    // ---- ADR-0034：投影 family 擴張 ----

    fn try_project(name: &str) -> Result<DocumentProjection> {
        let (content, styles) = fixture_parts(name);
        project_text_document(&content, &styles, &control())
    }

    // ---- ADR-0069 `K-2`：三桶的登錄域、勝出規則與跨桶查找序的釘住測試 ----
    //
    // 這三根釘的是 `K-1` 立為契約的解析規則。在此之前這個選擇**沒有任何測試**
    // ——repo 的 101 份可剖析 fixture 內重複鍵為 0（獨立掃描複驗），所以
    // 「403 個測試全綠」從來不是「這個選擇沒有契約後果」的證據，只是沒有輸入
    // 走到那裡。每一根都附紅路徑，見 `probes/2026-08-23-adr-0069-pinning/`。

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

    /// `K-2` 第 1 根：**同 part 同鍵重複，文件序後者勝**；且該輸入上
    /// `autoContentStyles` 為 **distinct 鍵數**，不是 `style:style` 元素數。
    ///
    /// 這一根同時釘 `K-1` (ii) 與 `K-4` 的計數語意。計數語意此前**在任何有重複
    /// 的輸入上都沒有釘子**，因為 repo 的 fixture 重複鍵是 0／101。
    ///
    /// 紅路徑：`db.auto_content.insert(...)` 改為 `.entry(...).or_insert(...)`
    /// （留底 `probes/2026-08-22-adr-0068-probes/first-wins-mutation.patch`）。
    #[test]
    fn adr0069_k2_同part同鍵重複取文件序後者且計數為distinct鍵數() {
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
            "`K-1` (ii)：同 part 同鍵重複由文件序**後者**勝；取到 start 即 first-wins"
        );
        assert_eq!(
            projection.stats.auto_content_styles, 1,
            "`K-4`：計的是 distinct (family, name) 鍵數，不是 style:style 元素數。\
             兩個元素、一個鍵 ⇒ 1"
        );
    }

    /// `K-4` description 的**否定全稱**：重複定義不被任何其他欄位回報。
    ///
    /// description 的末句是對**整份投影**的否定全稱——「duplicate definitions are
    /// neither counted separately **nor reported by any other field**」——而
    /// `K-2` 第 1 根只斷言 `stats.autoContentStyles == 1`。「沒有別的欄位報告了
    /// 重複」在落地批次內**沒有任何釘子**（`adr-0069-rev1-review.md` 的 `B6`）。
    ///
    /// 釘法：一份含重複鍵的文件與它的**去重孿生檔**（保留勝出的那一份定義），
    /// 兩者的投影必須逐欄相同。任何日後新增的欄位若洩漏了重複的存在，這裡就紅——
    /// 這是對「任何其他欄位」的檢查，不是對某個具名欄位的檢查。
    ///
    /// **上限如實**：它比對的是 `Projection` 這個型別的全部欄位；投影之外的邊界
    /// 欄位（`source.*` 等輸入自身的性質）不在此，那些本來就會因輸入不同而不同。
    #[test]
    fn adr0069_k4_重複定義不被任何其他欄位回報() {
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
        // 去重孿生檔：只留**勝出**的那一份（文件序後者，依 `K-1` (ii)）。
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
            "`K-4`：重複定義的存在洩漏到了投影的某個欄位——description 的末句\
             「nor reported by any other field」是規範，不是描述"
        );
    }

    /// `K-2` 第 2 根：**跨 part `common` 同鍵，`content.xml` 側勝**。
    ///
    /// 攝取序是先 `styles.xml` 後 `content.xml`，故後者覆蓋。`content.xml` 內
    /// 出現 `office:styles` 是不合規輸入——`K-1` 明文本條買到的是決定性與變更
    /// 訊號，不是對輸入合法性的背書。
    ///
    /// 紅路徑：對調兩次 `collect_styles()` 的呼叫序。
    #[test]
    fn adr0069_k2_跨part同鍵common由content側勝() {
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
            "`K-1` (ii)：攝取序先 styles.xml 後 content.xml ⇒ content 側勝"
        );
        assert_eq!(projection.stats.common_styles, 1, "同鍵跨 part 仍是一個鍵");
    }

    /// `K-2` 第 3 根：**跨桶查找序——`auto_content` 先於 `common`**。
    ///
    /// 紅路徑：對調 `resolve_chain()` 內 `or_else` 的查找序。
    #[test]
    fn adr0069_k2_跨桶查找序auto先於common() {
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
            "`K-1` (iii)：具名查找先 auto_content 後 common；取到 start 即查找序相反"
        );
    }

    /// ADR-0035 §4 gate 3：本版每列**只有主引用**。
    ///
    /// `secondary` 非空即代表一個節點有多個樣式引用，而 §2.3 列出的三個問題
    /// （相同 `propertyKey` 誰勝出、`computedProperties[]` 如何表達來自哪一個
    /// ref、既有 `project` 回應內容如何改變）在本版**尚未回答**。解除這條約束
    /// 必須先有回答那三個問題的 ADR。
    #[test]
    fn adr0035_本版每列只有主引用() {
        for spec in NODE_SPECS {
            assert!(
                spec.secondary.is_empty(),
                "kind `{}` 有 {} 個次要引用；ADR-0035 §2.3 要求本版恆為空",
                spec.kind,
                spec.secondary.len()
            );
            assert_eq!(spec.primary.role, "primary");
            assert_eq!(spec.refs().count(), 1);
        }
    }

    /// ADR-0032 §2.4.6 的承載物：**automatic style 的 scope 即其所在 part**。
    ///
    /// 該 ADR 把第 6 款（跨 part 使用者）判為**結構上恆假**，並據此
    /// **不**實作為執行期檢查——理由是加一個永遠不觸發的檢查等於加一段永遠
    /// 沒有 fixture 的路徑。第三審接受該判斷，但指出「恆假」這個性質本身
    /// 當時**沒有被任何東西釘住**：它靠的是 `collect_styles()` 的一行註解。
    ///
    /// 本測試給它承載物，且**可以觸發**：在 `styles.xml` 的
    /// `office:automatic-styles` 放一個與 `content.xml` 同名的 automatic
    /// style，斷言 content 節點的鏈解析**不**取到它。
    #[test]
    fn adr0032_styles內的同名automatic_style不參與content的鏈解析() {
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

        // 情境 A：content.xml 自己也定義 P1。取到的必須是 content 那一份。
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
            "必須取 content.xml 的 P1；取到 center 即代表 styles.xml 的 \
             automatic style 進了登錄範圍"
        );

        // 情境 B：content.xml **沒有** P1。styles.xml 的同名者不得被取用——
        // 該引用應維持未解析，而不是靜默借用另一個 part 的定義。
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
            "styles.xml 的 automatic style 不得被 content 的鏈解析取用"
        );
        assert_eq!(
            projection.stats.unresolved_style_refs,
            vec!["P1".to_owned()],
            "應如實回報為未解析，而非靜默略過"
        );
    }

    /// ADR-0035 §4 gate 6：未分類的樣式引用使整份投影 fail closed，
    /// 且診斷**指名是哪一個三元組**。
    ///
    /// 一個不說是哪一個的碼，只完成了「讓文件自己說有一個你沒處理的引用」
    /// 的前半——呼叫端知道有，卻不知道是什麼。這是 ADR-0027／ADR-0031／
    /// ADR-0034 §2.7.1 第 5 項處理過三次的同一種資訊缺失（§2.5.1）。
    #[test]
    fn adr0035_未分類的樣式引用使投影fail_closed且指名三元組() {
        let error = try_project("P7-PROJ-UNCLASSIFIED-REF.odt")
            .expect_err("未分類的樣式引用必須拒絕整份投影");
        let diagnostic = error.diagnostic();
        assert_eq!(diagnostic.code, "PROJECTION_UNCLASSIFIED_STYLE_REFERENCE");
        assert_eq!(diagnostic.part.as_deref(), Some("content.xml"));
        assert_eq!(
            diagnostic.detail.as_deref(),
            Some("draw:rect@{urn:x-odf-rs:test:unclassified:1.0}style-ref"),
            "cause 必須指名觸發拒絕的 (元素, 屬性)"
        );

        // 同一份 fixture 若把該三元組分類掉就會通過——確認拒絕的成因**是**
        // 分類表，不是那份文件的其他構造。
        //
        // **載體是外來命名空間的合成屬性，不是真實 ODF 載體。** 本 fixture 原用
        // `draw:rect@draw:style-name`，其「未分類」是**語料條件式**的，ADR-0083 §2.1
        // 把它收進表後這道 gate 就量不到東西了（該次落地即由下面這條守衛擋下）。
        // 分類表按定義會長到任何「值可能是樣式名」的真實三元組上，故沒有真實三元組
        // 能長期擔任「恆未分類」；外來命名空間的屬性可以。見
        // `tools/build_projection_fixtures.py` 的 `unclassified_reference()`。
        assert!(
            classify_reference(
                CONTENT,
                (DRAW_NAMESPACE, "rect"),
                ("urn:x-odf-rs:test:unclassified:1.0", "style-ref"),
            )
            .is_none(),
            "本測試假設該三元組未分類；若日後將其分類，須改用另一個未分類者"
        );
    }

    /// ADR-0035 §4 gate 8：分類表的 `node-ref` 類與 `NODE_SPECS` 的 refs
    /// **逐項相等**。
    ///
    /// 兩張表各自可改，這條斷言使它們不能分歧：新增一個 kind 卻沒把它的引用
    /// 屬性列為 `node-ref`，掃描就會把該屬性當成「未分類」而拒絕整份投影；
    /// 反之則是分類表宣稱投影讀某個屬性、實際沒讀。
    #[test]
    fn adr0035_node_ref類逐項等於規格表() {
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
            "分類表的 node-ref 類與 NODE_SPECS 的 refs 不一致"
        );

        // `node-ref` 皆位於 content.xml——ADR-0030 §2.3.2 的 part scope。
        for source in STYLE_REFERENCE_SOURCES {
            if source.class == RefClass::NodeRef {
                assert_eq!(source.part, CONTENT, "node-ref 只在 content.xml");
            }
        }
    }

    /// ADR-0066 §3.2.2：`list_valued()` **恰為**釘選 schema 中
    /// `styleNameRefs` 型的屬性——三份 schema（1.2／1.3／1.4）各自動態解析。
    ///
    /// 這條測試釘的是「與釘選 schema 同步」，不是鍵的形狀
    /// （ADR-0066 §3.2.2 已證：在三份 schema 中 `styleNameRefs` ⟺
    /// local name ∈ {`class-names`, `stroke-dash-names`}，故以 local name 為鍵
    /// 與以 `(namespace, local)` 為鍵**外延相同**，任何變異都分辨不出。
    /// 選 `(namespace, local)` 只為與表的其餘部分同形）。
    ///
    /// 解析方式與 `adr0038_命名空間清單與schema_lock各版本雙向相等` 同形：
    /// 走 `SchemaCatalog` 的**已驗 SHA-256** 資產，不是直接讀檔。
    #[test]
    fn adr0066_list_valued恰為釘選schema的style_name_refs屬性() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let catalog = SchemaCatalog::load_from_repository_root(&root).unwrap();

        let mut versions = 0usize;
        for version in OdfVersion::ALL.iter().copied() {
            let (_, text) = catalog
                .read_verified_asset(version, SchemaRole::Document)
                .unwrap();
            versions += 1;

            // RelaxNG 文法本身是 XML；以 xot 解析，找出內容為
            // `<ref name="styleNameRefs"/>` 的 `<attribute name="prefix:local">`。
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
                    .expect("ODF schema 的屬性名皆有前綴");
                let namespace = prefixes
                    .get(prefix)
                    .unwrap_or_else(|| panic!("schema 未宣告前綴 `{prefix}`"));
                from_schema.insert((namespace.clone(), attribute_local.to_owned()));
            }

            // 正控制：若解析出 0 個，這條測試就是空的。
            assert!(
                !from_schema.is_empty(),
                "自 ODF schema 解析出 0 個 styleNameRefs 屬性——解析壞了"
            );
            // 反平凡：每份 schema 各恰有這四個（1.1 亦然）。少解析到一個也會紅，
            // 否則「解析壞了但還剩一個」仍會通過。
            assert_eq!(
                from_schema.len(),
                4,
                "釘選 schema 的 styleNameRefs 屬性應為 4 個，實得 {from_schema:?}"
            );

            let from_code: BTreeSet<(String, String)> = from_schema
                .iter()
                .filter(|(namespace, local)| list_valued((namespace.as_str(), local.as_str())))
                .cloned()
                .collect();
            assert_eq!(
                from_code, from_schema,
                "有 styleNameRefs 屬性未被 list_valued() 認出"
            );
        }
        assert_eq!(
            versions,
            OdfVersion::ALL.len(),
            "每一份釘選 document schema 都要跑（ADR-0090 後為 {} 份）",
            OdfVersion::ALL.len()
        );

        // 反向：`list_valued()` 為真者**恰為**那四個，不多不少。
        // 量詞取 `STYLE_REFERENCE_SOURCES` 全表（172 列）——ADR-0066 §3.2.2。
        // 本註解在 ADR-0082 落地時漏改（當時已是 86），ADR-0083 落地時一併更正。
        let list_rows: BTreeSet<(&str, &str)> = STYLE_REFERENCE_SOURCES
            .iter()
            .filter(|source| list_valued(source.attribute))
            .map(|source| source.attribute)
            .collect();
        assert_eq!(
            list_rows,
            BTreeSet::from([(TEXT_NAMESPACE, "class-names")]),
            "分類表與釘選 schema 的 styleNameRefs 交集恰為 text:class-names"
        );
        assert!(list_valued((DRAW_NAMESPACE, "stroke-dash-names")));
        assert!(list_valued((DRAW_NAMESPACE, "class-names")));
        assert!(list_valued((PRESENTATION_NAMESPACE, "class-names")));
        // 單值位置：`styleNameRef`（單一 NCName 或空），**不得**被判為清單。
        assert!(!list_valued((TEXT_NAMESPACE, "style-name")));
        assert!(!list_valued((STYLE_NAMESPACE, "parent-style-name")));
        // 無 OASIS 型別的 loext 擴充屬性：明文裁定取整值（ADR-0066 §3.2.1）。
        assert!(!list_valued((LOEXT_NAMESPACE, "marker-style-name")));
    }

    const RELAXNG_NAMESPACE: &str = "http://relaxng.org/ns/structure/1.0";

    /// 自 RelaxNG 文法原文取 `xmlns:prefix="..."` 綁定。
    ///
    /// 與 `foreign_content.rs` 的同名解析同形（ODF 的三份 schema 都把全部
    /// 前綴宣告在根元素上；1.2 的 `<attribute>` 沒有 `rng:` 前綴，
    /// 故元素比對走命名空間而非前綴）。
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

    /// ADR-0066 §3.2.4：family 可指涉性對照**涵蓋** content 側閘門域全部 63 列，
    /// 且可判定的那 8 列與 `NODE_SPECS` 逐項一致。
    ///
    /// 這條測試同時把閘門域的分佈（**可判定 8 ／無標註 55**）釘成
    /// 回歸事實：日後若分類表加列、或 `NODE_SPECS` 改 family，數字對不上即紅。
    ///
    /// **本測試於 ADR-0082 §2.1 補列時如設計般開火**（35 → 40），
    /// **於 ADR-0083 補列時再次開火**（40 → 63）。
    /// ADR-0066 §2.5 登錄的分佈（全表 55／content 側 36／`NotAReference` 1／
    /// 閘門域 35／可判定 6／無標註 29）是最早的量測；
    /// ADR-0082 補列後為全表 86／content 側 43／`NotAReference` 3／閘門域 40／
    /// 可判定 6／無標註 34；**ADR-0083 補列後為全表 172／content 側 86／
    /// `NotAReference` 23／閘門域 63／可判定 6／無標註 57**。
    /// 兩次新增的閘門列皆 `KnownUnread`、皆無 family 標註，
    /// 故一律 fail-closed 計入——閘門**變嚴**，這是 ADR-0082 §2.3 與
    /// ADR-0083 §5.2 第 4 項判 `converge` 升版的機理。
    /// **ADR-0091 §2.6 是第一次方向相反的變動**：不補列，而是把 content 側
    /// `table:table-row`／`table:table-column` 兩列自 `KnownUnread` 翻為
    /// `NodeRef`，故全表 172、閘門域 63 皆不變，只是**可判定 6 → 8、
    /// 無標註 57 → 55**——閘門母域退出兩個位置，受理面擴大。
    /// **它不是「24 列不可指涉 paragraph」的證明**——那是 ODF 語意判讀，
    /// 本 repo 沒有可導出它的資產（ADR-0066 §6 第 13 項）。
    #[test]
    fn adr0066_family可指涉性對照涵蓋閘門域且與node_specs一致() {
        let gate_domain: Vec<&RefSource> = STYLE_REFERENCE_SOURCES
            .iter()
            .filter(|source| {
                source.part == CONTENT
                    && matches!(
                        source.class,
                        RefClass::NodeRef | RefClass::Chain | RefClass::KnownUnread
                    )
            })
            .collect();
        assert_eq!(gate_domain.len(), 63, "ADR-0083 補列後的閘門域為 63 列");

        let mut determinate = 0usize;
        let mut fail_closed = 0usize;
        for source in &gate_domain {
            match referenceable_families(source.element, source.attribute) {
                Some(families) => {
                    determinate += 1;
                    assert_eq!(
                        source.class,
                        RefClass::NodeRef,
                        "只有 node-ref 類可由 NODE_SPECS 判定 family：{:?}",
                        (source.element, source.attribute)
                    );
                    let spec = node_spec(source.element.0, source.element.1)
                        .expect("node-ref 類的元素必在 NODE_SPECS");
                    let expected: Vec<&str> = spec
                        .refs()
                        .filter(|style_ref| style_ref.attr == source.attribute)
                        .map(|style_ref| style_ref.family)
                        .collect();
                    assert_eq!(families, expected.as_slice());
                }
                None => {
                    fail_closed += 1;
                    assert!(
                        matches!(source.class, RefClass::Chain | RefClass::KnownUnread),
                        "node-ref 類不得無 family 標註：{:?}",
                        (source.element, source.attribute)
                    );
                }
            }
        }
        assert_eq!(determinate, 8, "ADR-0066 §2.5：family 可判定者為 8 列");
        assert_eq!(fail_closed, 55, "ADR-0091 翻面後無 family 標註者為 55 列");

        // 八個可判定位置逐項（ADR-0066 §2.5 明列六個，ADR-0091 §2.6 補後兩個）。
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
                "可判定的位置不得對任意 family 都回真"
            );
        }

        // fail-closed 的方向：無標註者對**任何** family 都回真。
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

        // `draw:frame` 的兩個屬性分屬兩類，不得互相汙染。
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
            "draw:frame@draw:text-style-name 是 KnownUnread，無 family 標註"
        );
    }

    /// ADR-0066 §3.2.4：`gate_positions()` 對兩個圍欄 family 的過濾力。
    ///
    /// `paragraph` 少掉 `text:span`／`table:table`／`table:table-cell`／
    /// `table:table-row`／`table:table-column`／`draw:frame` 六個 node-ref
    /// 位置（`R13`／`R2` 的機理即此）；`text` 少掉 `text:p`／`text:h` 與那五個。
    ///
    /// **被排除的個數只在 node-ref 類變動時改變。** 純粹的補列不動它——
    /// ADR-0082 §2.1 補進閘門域的 5 列、ADR-0083 §2.2／§2.3 再補進的 23 列，
    /// 全為 `KnownUnread` 且無 family 標註（其元素皆不在 `NODE_SPECS`），
    /// 故只動 `all`。**ADR-0091 §2.6 是第一個反例**：它不補列（`all` 仍為 63），
    /// 卻把 content 側 `table:table-row`／`table:table-column` 翻為 `NodeRef`，
    /// 於是被排除者由 4／5 變為 **6／7**。先前寫在此處的
    /// 「被排除的個數不隨補列改變」自 ADR-0091 起不成立，已改寫為上述形式。
    #[test]
    fn adr0066_gate_positions依family過濾node_ref位置() {
        let all = 63usize;
        let paragraph = gate_positions("paragraph");
        let text = gate_positions("text");
        assert_eq!(
            paragraph.len(),
            all - 6,
            "paragraph 應排除 6 個 node-ref 位置"
        );
        assert_eq!(text.len(), all - 7, "text 應排除 7 個 node-ref 位置");

        let span = (
            (TEXT_NAMESPACE, "span"),
            (TEXT_NAMESPACE, "style-name"),
            false,
        );
        assert!(!paragraph.contains(&span), "R2：span 不可指涉 paragraph");
        assert!(text.contains(&span));

        let cell = (
            (TABLE_NAMESPACE, "table-cell"),
            (TABLE_NAMESPACE, "style-name"),
            false,
        );
        assert!(
            !paragraph.contains(&cell),
            "R13：table-cell 不可指涉 paragraph"
        );
        assert!(!text.contains(&cell));

        // 清單臂：`text:class-names` 在兩個 family 都保留（KnownUnread，fail-closed），
        // 且其值形狀為清單。
        for family in ["paragraph", "text"] {
            let positions = gate_positions(family);
            let class_names: Vec<_> = positions
                .iter()
                .filter(|(_, attribute, _)| *attribute == (TEXT_NAMESPACE, "class-names"))
                .collect();
            assert_eq!(class_names.len(), 3, "content 側 class-names 有 3 列");
            assert!(
                class_names.iter().all(|(_, _, is_list)| *is_list),
                "class-names 必須是清單臂"
            );
        }

        // `NotAReference` 永不入閘門域（`K10` 的精確度保證）。
        assert!(
            !paragraph.iter().any(
                |(element, attribute, _)| *element == (TABLE_NAMESPACE, "table")
                    && *attribute == (TABLE_NAMESPACE, "name")
            ),
            "table:table@table:name 是 NotAReference，不得入閘門域"
        );
    }

    /// ADR-0035 §2.5：分類表本身無重複三元組。
    ///
    /// 重複列會使 `classify_reference()` 的線性查找靜默取到第一筆，
    /// 兩列若分類不同就成了「看起來已分類、實際看的是哪一列不確定」。
    #[test]
    fn adr0035_分類表無重複三元組() {
        let mut triples: Vec<_> = STYLE_REFERENCE_SOURCES
            .iter()
            .map(|source| (source.part, source.element, source.attribute))
            .collect();
        let count = triples.len();
        triples.sort_unstable();
        triples.dedup();
        assert_eq!(triples.len(), count, "STYLE_REFERENCE_SOURCES 有重複三元組");
        assert_eq!(
            count, 172,
            "ADR-0035 §2.5.2 的 55 列加 ADR-0082 的 31 列加 ADR-0083 的 74 ＋ 12 列"
        );
    }

    /// ADR-0082 §2.1 判準 1：分類表在 part 交換下**封閉**。
    ///
    /// 對表中每一列 `(part, element, attribute)`，`(另一 part, element, attribute)`
    /// 亦在表中。量化域是 `STYLE_REFERENCE_SOURCES` 自身——成員資格只能靠編輯
    /// 該常數改變，故本判準是工具封閉的枚舉，不是手工清單的鏡像。
    ///
    /// **這條取代了「逐列檢查有沒有漏補」**：先前表的 part 鍵化缺口
    /// （`probes/2026-08-29i-g7-operation-shape/README.md` §2.5.1 登錄過其中一個）
    /// 在本測試之下不能存在，補列時只補一個 part 會立刻轉紅。
    #[test]
    fn adr0082_分類表在part交換下封閉() {
        let triples: BTreeSet<(&str, (&str, &str), (&str, &str))> = STYLE_REFERENCE_SOURCES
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
            "分類表在 part 交換下不封閉，缺這些孿生列：{missing:?}"
        );
    }

    /// ADR-0082 §2.2 判準 2：孿生列的 class 由一條**全函式**決定，
    /// 該全函式寫成**自 content 側 class 到 styles 側 class 的映射**：
    ///
    /// | content 側 | styles 側 |
    /// | --- | --- |
    /// | `NodeRef` | `KnownUnread` |
    /// | `KnownUnread` | `KnownUnread` |
    /// | `NotAReference` | `NotAReference` |
    /// | `Chain` | `Chain` |
    ///
    /// 第一列的依據：投影的節點走訪只在 `content.xml` 的樹上進行
    /// （`adr0035_node_ref類逐項等於規格表` 末段釘住該 part scope），
    /// 故 `styles.xml` 側的同一載體**是**樣式引用而**不被投影讀取**
    /// ——那正是 `KnownUnread` 的定義。
    ///
    /// **本註解的前一版寫的是「兩者相等，或恰為 …」，那個述詞已被否決**：
    /// 「相等」臂會把 `(NodeRef, NodeRef)` 一併放行，而那正是上一段禁止的構型。
    /// ADR-0082 首輪兩位覆核者各自以實跑指出它不會轉紅（`A-1`）。
    /// 註解本身在治癒時漏改，由確認輪覆核者 `c` 的 `R2-C1` 指出。
    #[test]
    fn adr0082_孿生列的class遵守全函式() {
        let by_triple: BTreeMap<(&str, (&str, &str), (&str, &str)), RefClass> =
            STYLE_REFERENCE_SOURCES
                .iter()
                .map(|source| {
                    (
                        (source.part, source.element, source.attribute),
                        source.class,
                    )
                })
                .collect();
        // 全函式寫成**自 content 側 class 到 styles 側 class 的映射**，
        // 不是「兩側相等，或以下特例」。後者的「相等」臂會把
        // `(NodeRef, NodeRef)` 一併放行——那正是本測試要擋的東西，
        // 而 ADR-0082 首輪覆核（reviewer `b` 的 `A-1`）以實跑指出它沒擋。
        // `match` 的窮盡性使 `RefClass` 新增變體時作者必須在此表態。
        let expected_styles_side = |content: RefClass| match content {
            RefClass::NodeRef => RefClass::KnownUnread,
            RefClass::KnownUnread => RefClass::KnownUnread,
            RefClass::NotAReference => RefClass::NotAReference,
            RefClass::Chain => RefClass::Chain,
        };
        for ((part, element, attribute), class) in &by_triple {
            if *part != CONTENT {
                continue; // 每個載體只判一次，自 content 側判
            }
            let twin = *by_triple
                .get(&(STYLES, *element, *attribute))
                .expect("封閉性由 adr0082_分類表在part交換下封閉 保證");
            let expected = expected_styles_side(*class);
            assert_eq!(
                twin, expected,
                "{element:?}@{attribute:?}：content 側為 {class:?}，styles 側應為 {expected:?} 而實為 {twin:?}（ADR-0082 §2.2）"
            );
        }
    }

    /// ADR-0082 §2.1 判準 3：載體集合是**凍結期望**，且每個載體恰出現在兩個 part。
    ///
    /// **兩層，強度不同，分開講**：
    ///
    /// 1. **算術恆等** `172 == 2 × 86`——由表自身導出，任何只動一邊的編輯即紅。
    /// 2. **載體身分的凍結期望**——下表 86 列是 ADR-0083 落地時的載體集合。
    /// 3. **class 欄的凍結期望**（ADR-0083 首輪覆核 `B-1` 補入）——同一份清單另帶
    ///    content 側與 styles 側的 class；保列數的 class 對調在第 3 層之前**什麼都不會轉紅**。
    ///    它是**回歸釘樁**，不是自表導出的性質：真值源在
    ///    `STYLE_REFERENCE_SOURCES`，本清單是它的鏡像，分岔即為警報。
    ///    日後合法新增載體者必須同時改這裡與 `expected_carriers` 的長度，
    ///    那正是要它可見。
    ///
    /// **為什麼需要第 2 層**：ADR-0082 首輪覆核 reviewer `a` 的 `B-1` 實測——
    /// 只釘基數時，把一個載體**換掉**（刪 `text:index-title-template@text:style-name`
    /// 的兩列、加 `draw:polyline@draw:style-name` 的兩列）維持 43 與 86，
    /// 全 workspace 507 passed／0 failed，**沒有任何東西轉紅**。
    /// （該實驗所加的 `draw:polyline@draw:style-name` 已於 ADR-0083 §2.1 正式入表，
    /// 故日後重演該實驗須另選一個表外載體；記述保留原樣不改寫。）
    ///
    /// **本測試不宣稱**「與補列前的載體集合相同」——那是版本間的宣稱，
    /// 執行期看不到補列前的表，其查證在
    /// `probes/2026-08-30i-adr-0082-landing/table-diff.json`（ADR-0082）與
    /// `probes/2026-08-31b-adr-0083-projected-payoff/project-out.json`（ADR-0083 的
    /// `carrierOverlapWithBase` 與 `newRowsAlreadyInBase` 皆空）。
    #[test]
    fn adr0082_載體集合為凍結期望且每個載體恰兩個part() {
        let expected_carriers: [(&str, &str, &str, &str, &str, &str); 86] = [
            (TEXT_NAMESPACE, "a", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "a", TEXT_NAMESPACE, "visited-style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "bookmark", TEXT_NAMESPACE, "name", "NotAReference", "NotAReference"),
            (DRAW_NAMESPACE, "connector", DRAW_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (DRAW_NAMESPACE, "connector", DRAW_NAMESPACE, "text-style-name", "KnownUnread", "KnownUnread"),
            (LOEXT_NAMESPACE, "covered-table-cell", TABLE_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TABLE_NAMESPACE, "covered-table-cell", TABLE_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (DRAW_NAMESPACE, "custom-shape", DRAW_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (DRAW_NAMESPACE, "custom-shape", DRAW_NAMESPACE, "text-style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "date", STYLE_NAMESPACE, "data-style-name", "KnownUnread", "KnownUnread"),
            (STYLE_NAMESPACE, "default-style", STYLE_NAMESPACE, "family", "NotAReference", "NotAReference"),
            (DRAW_NAMESPACE, "enhanced-geometry", DRAW_NAMESPACE, "enhanced-path", "NotAReference", "NotAReference"),
            (DRAW_NAMESPACE, "frame", TEXT_NAMESPACE, "anchor-type", "NotAReference", "NotAReference"),
            (DRAW_NAMESPACE, "frame", DRAW_NAMESPACE, "style-name", "NodeRef", "KnownUnread"),
            (DRAW_NAMESPACE, "frame", DRAW_NAMESPACE, "text-style-name", "KnownUnread", "KnownUnread"),
            (DRAW_NAMESPACE, "g", DRAW_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (STYLE_NAMESPACE, "graphic-properties", TEXT_NAMESPACE, "anchor-type", "NotAReference", "NotAReference"),
            (STYLE_NAMESPACE, "graphic-properties", STYLE_NAMESPACE, "horizontal-rel", "NotAReference", "NotAReference"),
            (STYLE_NAMESPACE, "graphic-properties", STYLE_NAMESPACE, "vertical-rel", "NotAReference", "NotAReference"),
            (TEXT_NAMESPACE, "h", TEXT_NAMESPACE, "class-names", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "h", LOEXT_NAMESPACE, "marker-style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "h", TEXT_NAMESPACE, "style-name", "NodeRef", "KnownUnread"),
            (TEXT_NAMESPACE, "illustration-index", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "illustration-index-source", TEXT_NAMESPACE, "caption-sequence-name", "NotAReference", "NotAReference"),
            (TEXT_NAMESPACE, "index-entry-link-start", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "index-source-style", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "index-title", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "index-title-template", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (DRAW_NAMESPACE, "line", DRAW_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (DRAW_NAMESPACE, "line", DRAW_NAMESPACE, "text-style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "linenumbering-configuration", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "list", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "list-item", TEXT_NAMESPACE, "style-override", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "list-level-style-bullet", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "list-level-style-number", STYLE_NAMESPACE, "num-format", "NotAReference", "NotAReference"),
            (TEXT_NAMESPACE, "list-level-style-number", STYLE_NAMESPACE, "num-list-format-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "list-level-style-number", STYLE_NAMESPACE, "num-prefix", "NotAReference", "NotAReference"),
            (TEXT_NAMESPACE, "list-level-style-number", STYLE_NAMESPACE, "num-suffix", "NotAReference", "NotAReference"),
            (TEXT_NAMESPACE, "list-level-style-number", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "list-style", STYLE_NAMESPACE, "display-name", "NotAReference", "NotAReference"),
            (STYLE_NAMESPACE, "map", STYLE_NAMESPACE, "apply-style-name", "KnownUnread", "KnownUnread"),
            (STYLE_NAMESPACE, "master-page", STYLE_NAMESPACE, "next-style-name", "KnownUnread", "KnownUnread"),
            (STYLE_NAMESPACE, "master-page", STYLE_NAMESPACE, "page-layout-name", "KnownUnread", "KnownUnread"),
            (STYLE_NAMESPACE, "master-page", DRAW_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "notes-configuration", TEXT_NAMESPACE, "citation-body-style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "notes-configuration", TEXT_NAMESPACE, "citation-style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "notes-configuration", TEXT_NAMESPACE, "master-page-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "outline-level-style", STYLE_NAMESPACE, "num-list-format-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "outline-level-style", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "p", TEXT_NAMESPACE, "class-names", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "p", LOEXT_NAMESPACE, "marker-style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "p", TEXT_NAMESPACE, "style-name", "NodeRef", "KnownUnread"),
            (DRAW_NAMESPACE, "polyline", DRAW_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (DRAW_NAMESPACE, "polyline", DRAW_NAMESPACE, "text-style-name", "KnownUnread", "KnownUnread"),
            (DRAW_NAMESPACE, "rect", DRAW_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (DRAW_NAMESPACE, "rect", DRAW_NAMESPACE, "text-style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "section", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "sequence", TEXT_NAMESPACE, "name", "NotAReference", "NotAReference"),
            (TEXT_NAMESPACE, "sequence-decl", TEXT_NAMESPACE, "name", "NotAReference", "NotAReference"),
            (TEXT_NAMESPACE, "span", TEXT_NAMESPACE, "class-names", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "span", TEXT_NAMESPACE, "style-name", "NodeRef", "KnownUnread"),
            (STYLE_NAMESPACE, "style", STYLE_NAMESPACE, "display-name", "NotAReference", "NotAReference"),
            (STYLE_NAMESPACE, "style", STYLE_NAMESPACE, "family", "NotAReference", "NotAReference"),
            (STYLE_NAMESPACE, "style", LOEXT_NAMESPACE, "linked-style-name", "KnownUnread", "KnownUnread"),
            (STYLE_NAMESPACE, "style", STYLE_NAMESPACE, "list-style-name", "KnownUnread", "KnownUnread"),
            (STYLE_NAMESPACE, "style", STYLE_NAMESPACE, "master-page-name", "KnownUnread", "KnownUnread"),
            (STYLE_NAMESPACE, "style", STYLE_NAMESPACE, "next-style-name", "KnownUnread", "KnownUnread"),
            (STYLE_NAMESPACE, "style", STYLE_NAMESPACE, "parent-style-name", "Chain", "Chain"),
            (LOEXT_NAMESPACE, "table", TABLE_NAMESPACE, "name", "NotAReference", "NotAReference"),
            (TABLE_NAMESPACE, "table", TABLE_NAMESPACE, "name", "NotAReference", "NotAReference"),
            (LOEXT_NAMESPACE, "table", TABLE_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TABLE_NAMESPACE, "table", TABLE_NAMESPACE, "style-name", "NodeRef", "KnownUnread"),
            (LOEXT_NAMESPACE, "table-cell", TABLE_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TABLE_NAMESPACE, "table-cell", TABLE_NAMESPACE, "style-name", "NodeRef", "KnownUnread"),
            (LOEXT_NAMESPACE, "table-column", TABLE_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TABLE_NAMESPACE, "table-column", TABLE_NAMESPACE, "style-name", "NodeRef", "KnownUnread"),
            (TEXT_NAMESPACE, "table-formula", STYLE_NAMESPACE, "data-style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "table-of-content", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TEXT_NAMESPACE, "table-of-content-entry-template", TEXT_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (LOEXT_NAMESPACE, "table-row", TABLE_NAMESPACE, "style-name", "KnownUnread", "KnownUnread"),
            (TABLE_NAMESPACE, "table-row", TABLE_NAMESPACE, "style-name", "NodeRef", "KnownUnread"),
            (STYLE_NAMESPACE, "text-properties", FO_NAMESPACE, "font-style", "NotAReference", "NotAReference"),
            (STYLE_NAMESPACE, "text-properties", STYLE_NAMESPACE, "font-style-asian", "NotAReference", "NotAReference"),
            (STYLE_NAMESPACE, "text-properties", FO_NAMESPACE, "font-variant", "NotAReference", "NotAReference"),
            (STYLE_NAMESPACE, "text-properties", FO_NAMESPACE, "font-weight", "NotAReference", "NotAReference"),
            (STYLE_NAMESPACE, "text-properties", STYLE_NAMESPACE, "font-weight-asian", "NotAReference", "NotAReference"),
        ];
        let actual: BTreeSet<((&str, &str), (&str, &str))> = STYLE_REFERENCE_SOURCES
            .iter()
            .map(|source| (source.element, source.attribute))
            .collect();
        let frozen: BTreeSet<((&str, &str), (&str, &str))> = expected_carriers
            .iter()
            .map(|(ens, el, ans, at, _, _)| ((*ens, *el), (*ans, *at)))
            .collect();
        assert_eq!(frozen.len(), expected_carriers.len(), "凍結清單自身有重複");
        let added: Vec<_> = actual.difference(&frozen).collect();
        let removed: Vec<_> = frozen.difference(&actual).collect();
        assert!(
            added.is_empty() && removed.is_empty(),
            "載體集合與凍結期望分岔——新增 {added:?}／消失 {removed:?}。             若這是有意的變更，改本清單並在 ADR 內登錄。"
        );
        assert_eq!(
            STYLE_REFERENCE_SOURCES.len(),
            2 * actual.len(),
            "每個載體恰出現在兩個 part"
        );

        // **第 3 層：class 欄也釘住。** ADR-0083 首輪覆核 reviewer `a` 的 `B-1` 實測——
        // 只釘載體身分時，把兩列的 class **對調而保持列數**（例如 §2.3 的十二列之內），
        // 全 workspace 綠、`landing.py` 的 `L1`–`L6` 亦全 `True`；
        // 落地表的 class 欄當時**沒有任何機械承擔者**。
        //
        // 與第 2 層同性質：這是**回歸釘樁**，不是自表導出的性質。
        // `NodeRef` 那 6 列另由 `adr0035_node_ref類逐項等於規格表` 逐項釘住，
        // 孿生列的 class 另由 `adr0082_孿生列的class遵守全函式` 釘住；
        // 本層補的是**兩者都涵蓋不到的那一半**——同一個載體該是 `KnownUnread`
        // 還是 `NotAReference`。那是 ODF 語意判定，本 repo 沒有可導出它的資產，
        // 故只能以清單釘住（ADR-0083 §4.11 已將該項登錄為形式三的例外）。
        let actual_classes: BTreeSet<((&str, &str), (&str, &str), &str, &str)> =
            STYLE_REFERENCE_SOURCES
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
                        .expect("封閉性由 adr0082_分類表在part交換下封閉 保證");
                    (
                        source.element,
                        source.attribute,
                        class_name(source.class),
                        class_name(twin.class),
                    )
                })
                .collect();
        let frozen_classes: BTreeSet<((&str, &str), (&str, &str), &str, &str)> = expected_carriers
            .iter()
            .map(|(ens, el, ans, at, content_class, styles_class)| {
                ((*ens, *el), (*ans, *at), *content_class, *styles_class)
            })
            .collect();
        let class_added: Vec<_> = actual_classes.difference(&frozen_classes).collect();
        let class_removed: Vec<_> = frozen_classes.difference(&actual_classes).collect();
        assert!(
            class_added.is_empty() && class_removed.is_empty(),
            "載體的 class 與凍結期望分岔——實際 {class_added:?}／期望 {class_removed:?}。\
             若這是有意的變更，改本清單並在 ADR 內登錄。"
        );
    }

    fn class_name(class: RefClass) -> &'static str {
        match class {
            RefClass::NodeRef => "NodeRef",
            RefClass::Chain => "Chain",
            RefClass::KnownUnread => "KnownUnread",
            RefClass::NotAReference => "NotAReference",
        }
    }

    /// ADR-0035 §2.1：規格表的三個鍵——元素、kind、樣式引用屬性——皆唯一。
    ///
    /// 重複的 `element` 會使 `node_spec()` 的線性查找靜默取到第一列；
    /// 重複的 `kind` 會使 response schema enum 的比對（gate 4）失去意義。
    #[test]
    fn adr0035_規格表的元素與kind皆唯一() {
        let mut elements: Vec<_> = NODE_SPECS.iter().map(|spec| spec.element).collect();
        let count = elements.len();
        elements.sort_unstable();
        elements.dedup();
        assert_eq!(elements.len(), count, "NODE_SPECS 有重複的 element");

        let mut kinds: Vec<_> = NODE_SPECS.iter().map(|spec| spec.kind).collect();
        kinds.sort_unstable();
        kinds.dedup();
        assert_eq!(kinds.len(), count, "NODE_SPECS 有重複的 kind");
    }

    /// ADR-0035 §2.1：`node_spec()` 對表內每一列都查得到、且查到的是那一列。
    ///
    /// 這取代了 ADR-0034 §4 gate 6 的手寫鏡像測試——那個測試已被實測否證
    /// （加一個 kind 而不給 family，248 個測試全過），因為它列舉的是
    /// `NODE_KINDS` 這張**不被正式程式碼消費**的鏡像，而不是 `node_kind()`
    /// 自身。現在 family 由 `NodeSpec.primary` 攜帶，
    /// 「有節點卻沒有 family」在型別上不可表達，不需要測試去釘。
    #[test]
    fn adr0035_每列都可由元素查回自身() {
        for spec in NODE_SPECS {
            let (namespace, local) = spec.element;
            let found = node_spec(namespace, local).expect("表內元素必查得到");
            assert_eq!(found.kind, spec.kind);
            assert_eq!(found.primary.attr, spec.primary.attr);
            assert_eq!(found.primary.family, spec.primary.family);
        }
        assert!(node_spec(TABLE_NAMESPACE, "covered-table-cell").is_none());
        // ADR-0091 §2.1／§3：`table:table-row` 與 `table:table-column` 自本 ADR
        // 起**產生節點**，故先前的 `is_none()` 斷言翻為正向查回。
        // `covered-table-cell` 與 `custom-shape` 的負向斷言不變（§2.12）。
        for (local, kind, family) in [
            ("table-row", "table-row", "table-row"),
            ("table-column", "table-column", "table-column"),
        ] {
            let spec = node_spec(TABLE_NAMESPACE, local).expect("ADR-0091 §2.1 補入的兩列必查得到");
            assert_eq!(spec.kind, kind);
            assert_eq!(spec.primary.family, family);
            assert_eq!(spec.primary.attr, (TABLE_NAMESPACE, "style-name"));
        }
        assert!(node_spec(DRAW_NAMESPACE, "custom-shape").is_none());
    }

    /// gate 1／2／7：`table:table-cell` 與 `table:table` 讀 `table:style-name`，
    /// 且 computed 集合**非空**。
    #[test]
    fn adr0034_table與cell讀table_style_name且computed非空() {
        let projection = project("P7-PROJ-STYLED-TABLE.odt");
        let cells: Vec<_> = projection
            .nodes
            .iter()
            .filter(|node| node.kind == "table-cell")
            .collect();
        // 基底 fixture 本身有一個 4 格表格（皆無 table:style-name），
        // 本 fixture 另注入 2 格（其一帶 CELLA）。
        assert_eq!(cells.len(), 6, "table:table-cell 節點數");
        assert_eq!(
            cells
                .iter()
                .filter(|node| node.style_name.as_deref() == Some("CELLA"))
                .count(),
            1,
            "恰一格帶 CELLA"
        );
        let styled = cells
            .iter()
            .find(|node| node.style_name.as_deref() == Some("CELLA"))
            .expect("帶 table:style-name 的儲存格");
        assert!(
            styled.computed_properties.iter().any(|p| p.property_key
                == "style:table-cell-properties/fo:background-color"
                && p.value == "#ffff00"),
            "cell 的 computed 集合必須帶得到 table-cell-properties：{:?}",
            styled.computed_properties
        );

        let table = projection
            .nodes
            .iter()
            .find(|node| node.kind == "table" && node.style_name.as_deref() == Some("TBLA"))
            .expect("帶 table:style-name 的 table 節點");
        assert!(
            !table.computed_properties.is_empty(),
            "ADR-0034 §2.6：table 節點的 computed 集合不得為空"
        );
    }

    /// gate 7：`draw:frame` 讀 `draw:style-name`，family 為 `graphic`。
    #[test]
    fn adr0034_frame讀draw_style_name且computed非空() {
        let projection = project("P7-PROJ-STYLED-FRAME.odt");
        let frame = projection
            .nodes
            .iter()
            .find(|node| node.kind == "frame" && node.style_name.as_deref() == Some("GRA"))
            .expect("帶 draw:style-name 的 frame");
        assert!(
            frame
                .computed_properties
                .iter()
                .any(|p| p.property_key == "style:graphic-properties/style:vertical-pos"),
            "frame 的 computed 集合必須帶得到 graphic-properties：{:?}",
            frame.computed_properties
        );
    }

    /// gate 4：`table:covered-table-cell` **不**產生節點（ADR-0034 §2.3），
    /// 即使它帶著 `table:style-name`。
    #[test]
    fn adr0034_covered_cell不產生節點() {
        let plain = project("P7-PROJ-STYLED-TABLE.odt");
        let covered = project("P7-PROJ-COVERED-CELL.odt");
        let count = |projection: &DocumentProjection| {
            projection
                .nodes
                .iter()
                .filter(|node| node.kind == "table-cell")
                .count()
        };
        assert_eq!(
            count(&covered),
            count(&plain),
            "covered-table-cell 不得增加節點數"
        );
        assert!(
            !covered
                .nodes
                .iter()
                .any(|node| node.kind == "covered-table-cell"),
            "不得出現 covered-table-cell kind"
        );
    }

    /// gate 3：column／row 的 `table:default-cell-style-name` 使**整份投影**被拒
    /// （ADR-0034 §2.4：未實作的繼承來源不得被靜默忽略）。
    #[test]
    fn adr0034_預設儲存格樣式使投影fail_closed() {
        for name in ["P7-PROJ-COLUMN-DEFAULT.odt", "P7-PROJ-ROW-DEFAULT.odt"] {
            let error = try_project(name).unwrap_err();
            assert_eq!(
                error.diagnostic().code,
                "PROJECTION_UNSUPPORTED_CELL_DEFAULT_STYLE",
                "{name}"
            );
        }
    }

    #[test]
    fn 投影對相同輸入為決定性() {
        for name in FIXTURES {
            let first = project(name);
            let second = project(name);
            assert_eq!(first, second, "{name}");
        }
    }

    #[test]
    fn 屬性依key字典序且節點依文件順序() {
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
    fn 位址與樣式名皆為消費端可接受的形態() {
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
    fn 結構標記無樣式且帶樣式節點解析出鏈() {
        let projection = project("P7-ODT-AUTOMATIC.odt");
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
    fn provenance欄位值域受限且level自零起算() {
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
    fn 三個fixture的統計與封存實驗一致() {
        // EXP-P7-002 derived/summary.json 的 projection 區塊（節點數、auto style 數）。
        //
        // ADR-0034 起 `table:table-cell` 也產生節點，**ADR-0091 §2.1 起
        // `table:table-row`／`table:table-column` 亦然**，故 `nodeCount` 不再等於
        // 封存值：第三欄是**封存值**，其後三欄各是一次 kind 擴張所新增的節點數
        // （table-cell／table-row／table-column）。封存證據不改寫
        // （ADR-0034 §3、ADR-0091 §3 皆已登錄此為預期），此處以「封存值 ＋ 新增數」
        // 明文對照，使每一筆差額**必須被說明**而不是被覆蓋掉。
        let expected: [(&str, usize, usize, usize, usize, usize); 3] = [
            ("P7-ODT-AUTOMATIC.odt", 9, 6, 0, 0, 0),
            ("P7-ODT-CONVERTED-LIKE.odt", 18, 19, 0, 0, 0),
            ("P7-ODT-STYLE-CHAIN.odt", 13, 0, 4, 2, 1),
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
                    "{name} {kind} 節點數"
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
    fn 非text_family文件被拒絕() {
        let content = br#"<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"><office:body><office:spreadsheet/></office:body></office:document-content>"#;
        let styles = br#"<?xml version="1.0"?><office:document-styles xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"><office:styles/></office:document-styles>"#;
        let error = project_text_document(content, styles, &control()).unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            "PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED"
        );
    }
}
