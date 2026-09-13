//! ADR-0020：樣式操作（graduation 自 EXP-P7-004）。
//!
//! 三種 production operation 的 XML 層 mutation：`set_style_properties`
//! （node 模式含 copy-on-write）、`create_paragraph_style`、
//! `reanchor_paragraph_style`。語意以
//! `experiments/EXP-P7-004-style-operations/experiment.md` §1.3 為準。
//!
//! ADR-0092 §2.1／§2.2：`set_style_properties` 的 `paragraph-path` 模式改由
//! **落點元素**決定 family——`text:p`／`text:h` 為 `paragraph`（行為與 v3 逐
//! byte 相同）、`table:table-cell` 為 `table-cell`。其餘操作與 `style-name`
//! 模式維持 paragraph family。
//!
//! ADR-0094 §2.1／§2.2：該模式再擴一個落點 `draw:frame`（family `graphic`、
//! 引用屬性 `draw:style-name`）；`graphic` 之共用樣式走 clone 且保留原
//! `style:parent-style-name`；鍵白名單改為三 family 各一張（paragraph 釘住
//! 今日之四個 prefix）。`reanchor_paragraph_style` 以 §2.1 第 6 點之專屬圍欄
//! 維持只受理 paragraph 落點。
//!
//! 與 `operations.rs` 相同的防禦形態：preflight → 解析 → 前置條件 →
//! 套用 → 序列化 → preflight → reload 複驗後置條件。

use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::limits::ExecutionControl;
use crate::xml::{DRAW_NAMESPACE, TEXT_NAMESPACE, preflight_xml};
use serde::{Deserialize, Serialize};
use xot::{Node, Xot};

const OFFICE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const STYLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:style:1.0";
const FO_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0";
const SVG_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0";
const TABLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:table:1.0";

/// ADR-0089 §2.3：header 分類新增 `DEFLATE_LEVEL_HINT_NORMALIZATION`（§2.1）使一批
/// 先前於 commit 被 `PRESERVE_CONTAINER_UNCLASSIFIED_DIFF` 拒絕的來源轉為受理
/// ⇒ **接受面擴張**（ADR-0067 §2.2，構造見證：`probes/2026-08-30b-fa-level-bits-corpus-reach/apply-witness.txt`）
/// ⇒ 三個樣式操作各加一（v1 → v2）。
///
/// ADR-0090 §2.5：版本路由改依 odfvalidator（§2.1 R-1／R-2）使一類先前被
/// `SOURCE_DOCUMENT_INVALID` 拒絕的來源轉為受理 ⇒ **接受面擴張**（ADR-0067 §2.2）
/// ⇒ 三個樣式操作再各加一（v2 → v3）。
pub const SET_STYLE_PROPERTIES_VERSION: u64 = 7;
pub const CREATE_PARAGRAPH_STYLE_VERSION: u64 = 3;
pub const REANCHOR_PARAGRAPH_STYLE_VERSION: u64 = 3;

/// copy-on-write 產生的 automatic style 命名空間（EXP-P7-004 §1.3）。
const COW_PREFIX: &str = "P7OP";
const COW_LIMIT: u32 = 99;

/// `paragraph-path` 位址（element-index path，schema 已限制深度與位數）。
pub type ParagraphPath = Vec<usize>;

/// ADR-0092 §2.2：family 由落點元素推導；載體（引用屬性）與使用者母體隨 family。
///
/// ADR-0094 §2.2 增第三臂 `graphic`：落點 `draw:frame`、引用屬性
/// `draw:style-name`。
///
/// ADR-0095 §2.2 增第四臂 `table`：落點 `table:table`、引用屬性
/// `table:style-name`。
///
/// 位址型別、文法與 `anchorType` 字面 `paragraph-path` 皆不改（ADR-0092 §2.1
/// 第 4 點、ADR-0094 §2.1 第 4 點、ADR-0095 §2.1 第 4 點）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StyleFamily {
    Paragraph,
    TableCell,
    Graphic,
    Table,
}

impl StyleFamily {
    /// `style:family` 的字面值。
    const fn as_str(self) -> &'static str {
        match self {
            Self::Paragraph => "paragraph",
            Self::TableCell => "table-cell",
            Self::Graphic => "graphic",
            Self::Table => "table",
        }
    }

    /// 引用屬性（讀前置條件、寫重錨定）：paragraph 為 `text:style-name`、
    /// table-cell 為 `table:style-name`、graphic 為 `draw:style-name`、
    /// table 為 `table:style-name`。
    ///
    /// `draw:text-style-name`（frame 內文字之 paragraph 樣式）**不是** graphic
    /// 樣式之引用（ADR-0094 §2.2），其 local name 不是 `style-name`，故本表逐字
    /// 排除它。
    ///
    /// **`table` 與 `table-cell` 回同一對** `(table:, style-name)`——這不是筆誤：
    /// ADR-0095 §2.2，`table:style-name` 這個屬性名被 `table:table`、
    /// `table:table-column`、`table:table-row`、`table:table-cell` 與
    /// `table:covered-table-cell` **五種**元素攜帶，各依載體指向不同 family，
    /// **family 來自落點元素而非屬性名**（見 `landing_family()`）。
    const fn reference(self) -> (&'static str, &'static str) {
        match self {
            Self::Paragraph => (TEXT_NAMESPACE, "style-name"),
            Self::TableCell | Self::Table => (TABLE_NAMESPACE, "style-name"),
            Self::Graphic => (DRAW_NAMESPACE, "style-name"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StylePropertyAssignment {
    /// 形如 `style:paragraph-properties/fo:text-align`（schema 已驗格式）。
    pub property_key: String,
    pub property_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum StyleOperation {
    /// node 模式：樣式未共用且為 content automatic → 原地改；否則 CoW。
    SetNodeProperty {
        paragraph_path: ParagraphPath,
        expected_style_name: String,
        assignment: StylePropertyAssignment,
    },
    /// style 模式：直接改樣式定義，蓄意影響其全部使用者。
    SetStyleProperty {
        style_name: String,
        assignment: StylePropertyAssignment,
    },
    CreateParagraphStyle {
        style_name: String,
        parent_style_name: Option<String>,
        properties: Vec<StylePropertyAssignment>,
    },
    ReanchorParagraph {
        paragraph_path: ParagraphPath,
        expected_style_name: String,
        style_name: String,
    },
}

impl StyleOperation {
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::SetNodeProperty { .. } | Self::SetStyleProperty { .. } => "set_style_properties",
            Self::CreateParagraphStyle { .. } => "create_paragraph_style",
            Self::ReanchorParagraph { .. } => "reanchor_paragraph_style",
        }
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        match self {
            Self::SetNodeProperty { .. } | Self::SetStyleProperty { .. } => {
                SET_STYLE_PROPERTIES_VERSION
            }
            Self::CreateParagraphStyle { .. } => CREATE_PARAGRAPH_STYLE_VERSION,
            Self::ReanchorParagraph { .. } => REANCHOR_PARAGRAPH_STYLE_VERSION,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StyleMutationReport {
    pub name: String,
    pub operation_version: u64,
    pub matched_target: String,
    pub changed_part: String,
    /// `in-place`／`copy-on-write`／`style-definition`／`create`／`reanchor`
    pub mode: String,
    pub cow_style_name: Option<String>,
    pub target_postcondition: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StyleMutationOutcome {
    /// 重寫的 part 內容；`None` 表示該 part 保持原 bytes。
    pub content_bytes: Option<Vec<u8>>,
    pub styles_bytes: Option<Vec<u8>>,
    pub report: StyleMutationReport,
}

fn style_error(code: &str) -> PackageError {
    PackageError::new(Diagnostic::error(code))
}

/// 解析 `style:<props>-properties/<prefix>:<local>` 為（props local，attr ns，attr local）。
fn parse_property_key(key: &str) -> Result<(String, &'static str, String)> {
    let (elem, attr) = key
        .split_once('/')
        .ok_or_else(|| style_error("OPERATION_STYLE_KEY_UNSUPPORTED"))?;
    let props_local = elem
        .strip_prefix("style:")
        .filter(|local| local.ends_with("-properties"))
        .ok_or_else(|| style_error("OPERATION_STYLE_KEY_UNSUPPORTED"))?;
    let (attr_prefix, attr_local) = attr
        .split_once(':')
        .ok_or_else(|| style_error("OPERATION_STYLE_KEY_UNSUPPORTED"))?;
    let namespace = match attr_prefix {
        "fo" => FO_NAMESPACE,
        "style" => STYLE_NAMESPACE,
        "svg" => SVG_NAMESPACE,
        "text" => TEXT_NAMESPACE,
        // ADR-0094 §2.4 第 4 點。本表**無** family 分辨力，故擴它即擴全部落點；
        // 圍欄在 `check_key_family()`，兩者缺一即 §2.6 第 5 列轉紅。
        "draw" => DRAW_NAMESPACE,
        // ADR-0095 §2.4 第 2 點：`table:align` 是 `table` family 最頻之屬性
        // （母體 6,621 次，§1.2）。同上一臂之理由——擴本表即擴全部落點，
        // 其補償是 `check_key_family()` 之四臂皆明確列舉且另三臂不含 `table`。
        "table" => TABLE_NAMESPACE,
        _ => return Err(style_error("OPERATION_STYLE_KEY_UNSUPPORTED")),
    };
    Ok((props_local.to_owned(), namespace, attr_local.to_owned()))
}

/// family 相依的鍵白名單。**四個 family 各有一張**（ADR-0094 §2.4 第 4 點、
/// ADR-0095 §2.4 第 1 點）；
/// 不在白名單者回 `OPERATION_STYLE_KEY_UNSUPPORTED`（既有碼，不新增診斷碼）。
///
/// * `table-cell`（ADR-0092 §2.4，**本次不動**）：元素段須是 OASIS
///   `style:family="table-cell"` 內容模型允許的三個屬性元素之一，prefix 須是
///   `fo` 或 `style`；其餘（含 `svg:`、`text:`、`loext:`、
///   `style:graphic-properties`）拒。
/// * `graphic`（ADR-0094 §2.4 第 1、2 點）：元素段須是
///   `style:graphic-properties`／`style:paragraph-properties`／
///   `style:text-properties` 之一；prefix 依元素段而異——`style:graphic-properties`
///   下為 `fo`／`style`／`draw`／`svg`，另兩者下為 `fo`／`style`（`draw:`／`svg:`
///   於 paragraph-／text-properties 無 schema 定義）。故
///   `style:graphic-properties/text:anchor-type`（錨定屬元素側）與 `loext:*` 皆拒。
/// * `paragraph`（ADR-0094 §2.4 第 4 點）：**釘住今日之四個 prefix**
///   `{fo, style, svg, text}`，元素段不限——這正是 v5 的受理面。paragraph 今日對
///   prefix 無 family 白名單、全靠 `parse_property_key()` 的表，而本 ADR 把 `draw`
///   加進了那張表；此臂即其補償，使 paragraph 落點之輸入輸出與 v5 逐 byte 相同
///   （§2.6 第 5、13 列）。
/// * `table`（ADR-0095 §2.4 第 1 點）：元素段須是 `style:table-properties`
///   ——OASIS RelaxNG 中 `style:family="table"` 之內容模型**唯一**允許的屬性
///   元素（四版快照皆同，ADR-0095 §0 承重引用 44–47），且本母體之自動樣式子
///   元素普查**只有**它（6,621 個，§1.2）；prefix 須是 `fo`／`style`／`table`
///   ——母體 12 種相異屬性之前綴恰為此三者。故 `svg:`（如
///   `style:table-properties/svg:width`）、`loext:`、
///   `style:table-cell-properties/*`（外框屬儲存格，不在本 family）與
///   `style:paragraph-properties/*` 皆拒（§2.6 第 4 列）。
///   **本臂寫成「元素段 × 前綴集合」而非逐鍵列舉**（工單池 `T-0095-1`）：
///   逐鍵列舉會通過每一條判準，卻靜默拒絕沒有 fixture 觸及的需求鍵。
///
/// ADR-0095 §2.4 第 2 點把 `table` 加進 `parse_property_key()` 的前綴表，而該表
/// **無** family 分辨力；上列另三臂皆明確列舉且**皆不含 `table`**，即其補償
/// ——兩者缺一即 §2.6 第 5 列轉紅。
///
/// **白名單的執行者是本函式，不是 validator**（§2.4 第 3 點）：`office:version`
/// 缺席而依 ADR-0090 路由至 ODF 1.1 的文件，其 `style-properties-content` 為
/// `anyAttListOrElements`，validator 對屬性名無任何約束。
fn check_key_family(key: &str, family: StyleFamily) -> Result<()> {
    let (element_segment, attribute_segment) = key
        .split_once('/')
        .ok_or_else(|| style_error("OPERATION_STYLE_KEY_UNSUPPORTED"))?;
    let prefix = attribute_segment.split_once(':').map(|(prefix, _)| prefix);
    let allowed = match family {
        StyleFamily::Paragraph => matches!(prefix, Some("fo" | "style" | "svg" | "text")),
        StyleFamily::TableCell => {
            matches!(
                element_segment,
                "style:table-cell-properties"
                    | "style:text-properties"
                    | "style:paragraph-properties"
            ) && matches!(prefix, Some("fo" | "style"))
        }
        StyleFamily::Graphic => match element_segment {
            "style:graphic-properties" => {
                matches!(prefix, Some("fo" | "style" | "draw" | "svg"))
            }
            "style:paragraph-properties" | "style:text-properties" => {
                matches!(prefix, Some("fo" | "style"))
            }
            _ => false,
        },
        StyleFamily::Table => {
            matches!(element_segment, "style:table-properties")
                && matches!(prefix, Some("fo" | "style" | "table"))
        }
    };
    if allowed {
        Ok(())
    } else {
        Err(style_error("OPERATION_STYLE_KEY_UNSUPPORTED"))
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

fn set_attribute(xot: &mut Xot, node: Node, namespace: &str, local: &str, value: &str) {
    let ns = xot.add_namespace(namespace);
    let name = xot.add_name_ns(local, ns);
    xot.attributes_mut(node).insert(name, value.to_owned());
}

fn element_children(xot: &Xot, node: Node) -> Vec<Node> {
    xot.children(node)
        .filter(|child| xot.element(*child).is_some())
        .collect()
}

fn find_descendant(xot: &Xot, root: Node, namespace: &str, local: &str) -> Option<Node> {
    xot.descendants(root)
        .find(|node| is_element(xot, *node, namespace, local))
}

/// 落點元素 → family。受理面**恰為** `text:p`／`text:h`（paragraph）、
/// `table:table-cell`（table-cell，ADR-0092 §2.2）、`draw:frame`
/// （graphic，ADR-0094 §2.2）與 `table:table`（table，ADR-0095 §2.2）；
/// 其餘元素——含 `table:covered-table-cell`、`table:table-row`、
/// `table:table-column`、`table:table-header-rows`，以及其他攜帶
/// `draw:style-name` 的載體 `draw:custom-shape`／`draw:line`／`draw:g`／
/// `draw:connector`／`draw:rect`／`draw:polyline`，與 frame 的子元素
/// `draw:text-box`／`draw:image`——回 `None`，由呼叫端轉
/// `OPERATION_STYLE_TARGET_INVALID`（ADR-0092 §2.1 第 2 點、ADR-0094 §2.1
/// 第 2 點、ADR-0095 §2.1 第 2 點）。那些載體**是** graphic 或 table-cell 樣式
/// 的消費者（見 `style_user_count()`），但不是投影 kind，故不受理為落點。
///
/// **family 來自落點元素，不來自引用屬性名**（ADR-0095 §2.2）：`table:table`
/// 與 `table:table-cell` 同以 `table:style-name` 引用樣式，卻分屬 `table` 與
/// `table-cell` 兩個 family；`table:table-column`／`table:table-row`／
/// `table:covered-table-cell` 亦攜帶該屬性名，仍不受理為落點。
fn landing_family(xot: &Xot, node: Node) -> Option<StyleFamily> {
    if is_element(xot, node, TEXT_NAMESPACE, "p") || is_element(xot, node, TEXT_NAMESPACE, "h") {
        Some(StyleFamily::Paragraph)
    } else if is_element(xot, node, TABLE_NAMESPACE, "table-cell") {
        Some(StyleFamily::TableCell)
    } else if is_element(xot, node, DRAW_NAMESPACE, "frame") {
        Some(StyleFamily::Graphic)
    } else if is_element(xot, node, TABLE_NAMESPACE, "table") {
        Some(StyleFamily::Table)
    } else {
        None
    }
}

/// 依 element-index path 自 `office:text` 導航至受理之落點元素。
///
/// 函式名沿用 v3（ADR-0092 §2.1 第 4 點不改 `paragraph-path` 之錯名，
/// 本檔同此）；受理面自 ADR-0092 起由 `landing_family()` 界定。
fn navigate_paragraph(xot: &Xot, text_root: Node, path: &[usize]) -> Result<Node> {
    let mut current = text_root;
    for index in path {
        current = *element_children(xot, current)
            .get(*index)
            .ok_or_else(|| style_error("OPERATION_STYLE_TARGET_INVALID"))?;
    }
    if landing_family(xot, current).is_none() {
        return Err(style_error("OPERATION_STYLE_TARGET_INVALID"));
    }
    Ok(current)
}

/// 在容器（automatic-styles／office:styles）直下找指定 family 的 style:style。
///
/// ADR-0092 §2.8：查找是 family 相依的，故同名而不同 family 的樣式不串名。
fn find_family_style(xot: &Xot, container: Node, name: &str, family: StyleFamily) -> Option<Node> {
    element_children(xot, container).into_iter().find(|node| {
        is_element(xot, *node, STYLE_NAMESPACE, "style")
            && attribute(xot, *node, STYLE_NAMESPACE, "name") == Some(name)
            && attribute(xot, *node, STYLE_NAMESPACE, "family") == Some(family.as_str())
    })
}

/// 在容器直下找 family=paragraph 的 style:style（`style-name` 模式、
/// `create`／`reanchor` 與 paragraph 落點之載體；圍欄不變，§2.9）。
fn find_paragraph_style(xot: &Xot, container: Node, name: &str) -> Option<Node> {
    find_family_style(xot, container, name, StyleFamily::Paragraph)
}

/// ADR-0093 §2.1 第 1 點：**selection** 語意的查找。與上面兩個 **existence**
/// 查找器（連同 `style_name_taken`）構成**兩個不相交的符號集**。
///
/// existence 問「有沒有」——兩個仍然是有，故 `create` 的「已存在」與 `P7OP<n>`
/// 配置器的碰撞檢查**不改**（§2.3：誤用本函式會把「兩個」判成「沒有」而建第三
/// 個）。selection 問「是哪一個」——同一個容器內同 `style:family` 同 `style:name`
/// 的 `style:style` 有兩個以上時，本 repo **說不出**哪一份是目標（投影依
/// ADR-0069 `K-2` 取文件序後者、v4 的查找器取前者），故 fail closed。
///
/// 三個分支（§2.1 第 1 點）：
/// * 恰 **1** ⇒ `Ok(Some(node))`，與 v4 逐節點回同一節點；
/// * **0** ⇒ `Ok(None)`，呼叫端沿用既有之「不存在」路徑
///   （`OPERATION_STYLE_NOT_FOUND` 逐字不動，§2.2 第 4 點）；
/// * **≥ 2** ⇒ `Err(TARGET_DUPLICATE)`。`engine.rs` 的 `operation_failure()`
///   既有臂已把該內部碼對映為公開碼 `OPERATION_TARGET_AMBIGUOUS`，故 engine
///   **零改動**（§2.2 第 1 點）；不附 `diagnostics[]`、不新增回應欄位、不新增
///   公開碼（§2.2 第 3 點、§2.9）。
///
/// **唯一性只看 `style:name` 與 `style:family`，不看內容**（§2.1 第 3 點）：真實
/// 母體 2,736 組同名群**全部**逐屬性相同，仍然拒——改其一即分裂，其餘讀者取哪
/// 一份本 repo 無證據。**不造「相同則視為一」的比較器**（§2.9）。clone 臂亦拒：
/// 本函式在臂之決定**之前**。
///
/// 容器不擴不縮（§2.1 第 2 點）；本函式**不依 family 分支**（§2.1 第 5 點）。
fn resolve_family_style(
    xot: &Xot,
    container: Node,
    name: &str,
    family: StyleFamily,
) -> Result<Option<Node>> {
    let mut matched = element_children(xot, container).into_iter().filter(|node| {
        is_element(xot, *node, STYLE_NAMESPACE, "style")
            && attribute(xot, *node, STYLE_NAMESPACE, "name") == Some(name)
            && attribute(xot, *node, STYLE_NAMESPACE, "family") == Some(family.as_str())
    });
    let first = matched.next();
    if first.is_some() && matched.next().is_some() {
        return Err(style_error("TARGET_DUPLICATE"));
    }
    Ok(first)
}

/// family=paragraph 的 selection 查找（`style-name` 模式與 paragraph 之
/// postcondition）。與 `find_paragraph_style` 同載體、不同語意。
fn resolve_paragraph_style(xot: &Xot, container: Node, name: &str) -> Result<Option<Node>> {
    resolve_family_style(xot, container, name, StyleFamily::Paragraph)
}

/// ADR-0092 §2.3 第 2 點：`table-cell` 之 `P7OP<n>` 碰撞檢查橫跨 content.xml
/// 的 `office:automatic-styles` 與 styles.xml 的 `office:styles`，且**不限
/// family**——只查目標 family 或只查 content.xml 的配置器會把別人佔用的名字
/// 當成空位。paragraph 之 CoW 配置器不動（§2.9）。
fn style_name_taken(
    content: &Xot,
    auto_root: Node,
    styles: &Xot,
    common_root: Node,
    name: &str,
) -> bool {
    let taken = |xot: &Xot, container: Node| {
        element_children(xot, container).into_iter().any(|node| {
            is_element(xot, node, STYLE_NAMESPACE, "style")
                && attribute(xot, node, STYLE_NAMESPACE, "name") == Some(name)
        })
    };
    taken(content, auto_root) || taken(styles, common_root)
}

/// 指定樣式名的使用者母體大小（決定 in-place 或 clone）。
///
/// ADR-0092 §2.2：
/// * `paragraph`：導覽根下 `text:p`／`text:h` 之 `text:style-name`（**不變**）。
/// * `table-cell`：導覽根下 `table:table-cell` **與** `table:covered-table-cell`
///   之 `table:style-name`，**加** `table:table-column`／`table:table-row` 之
///   `table:default-cell-style-name`，**再加** content.xml `office:automatic-styles`
///   中 `style:parent-style-name` 等於該名之 `style:style`（繼承消費者）。
///   三類都是該樣式的消費者；漏計會讓 in-place 分支改寫一個別人也在用、
///   或被別人繼承的定義。
///
/// ADR-0094 §2.2 表末列：
/// * `graphic`：導覽根下**任一元素**之 `draw:style-name` 等於該名者——母體對
///   **元素名封閉**，不限 `draw:frame`：`draw:custom-shape` 等六種真實載體，
///   與日後 schema 新增而本 repo 未列的載體，一律計入。以元素名列舉會讓
///   in-place 改寫一個圖形也在用的定義。**加** content.xml
///   `office:automatic-styles` 中 `style:parent-style-name` 等於該名之
///   `style:style`（繼承消費者，與 `table-cell` 同）。
///   `draw:text-style-name`**不計**——它指向 paragraph 樣式，不是 graphic
///   樣式之引用（§2.2；其 local name 不是 `style-name`，故本述詞逐字排除它）。
///
/// ADR-0095 §2.2 表末列：
/// * `table`：導覽根下 **`table:table`** 元素之 `table:style-name` 等於該名者
///   ——母體對**載體元素種類封閉**，不是「任一攜帶 `table:style-name` 之元素」。
///   `table:style-name` 被 `table:table`、`table:table-column`、
///   `table:table-row`、`table:table-cell` 與 `table:covered-table-cell`
///   **五種**元素攜帶（四版 RelaxNG 快照皆使 `covered-table-cell` 引用
///   `table-table-cell-attlist`），各指向 `table`／`table-column`／`table-row`
///   ／`table-cell`／`table-cell` family；`table` family 樣式之消費者依 schema
///   **恰為** `table:table`。以任一載體計會把**同名之 `table-cell` 樣式**的
///   儲存格使用者折進本數，使單一使用者之表格被誤判為共用而走 clone
///   （§2.6 第 7 列之紅案）。**加** content.xml `office:automatic-styles` 中
///   `style:parent-style-name` 等於該名之 `style:style`（繼承消費者，與
///   `table-cell`／`graphic` 同）。
fn style_user_count(
    xot: &Xot,
    text_root: Node,
    auto_root: Node,
    style_name: &str,
    family: StyleFamily,
) -> usize {
    match family {
        StyleFamily::Paragraph => xot
            .descendants(text_root)
            .filter(|node| {
                (is_element(xot, *node, TEXT_NAMESPACE, "p")
                    || is_element(xot, *node, TEXT_NAMESPACE, "h"))
                    && attribute(xot, *node, TEXT_NAMESPACE, "style-name") == Some(style_name)
            })
            .count(),
        StyleFamily::TableCell => {
            let anchored = xot
                .descendants(text_root)
                .filter(|node| {
                    let by_style_name = (is_element(xot, *node, TABLE_NAMESPACE, "table-cell")
                        || is_element(xot, *node, TABLE_NAMESPACE, "covered-table-cell"))
                        && attribute(xot, *node, TABLE_NAMESPACE, "style-name") == Some(style_name);
                    let by_default_cell = (is_element(xot, *node, TABLE_NAMESPACE, "table-column")
                        || is_element(xot, *node, TABLE_NAMESPACE, "table-row"))
                        && attribute(xot, *node, TABLE_NAMESPACE, "default-cell-style-name")
                            == Some(style_name);
                    by_style_name || by_default_cell
                })
                .count();
            let inheritors = element_children(xot, auto_root)
                .into_iter()
                .filter(|node| {
                    is_element(xot, *node, STYLE_NAMESPACE, "style")
                        && attribute(xot, *node, STYLE_NAMESPACE, "parent-style-name")
                            == Some(style_name)
                })
                .count();
            anchored + inheritors
        }
        StyleFamily::Graphic => {
            let (ref_namespace, ref_local) = StyleFamily::Graphic.reference();
            let carriers = xot
                .descendants(text_root)
                .filter(|node| {
                    xot.element(*node).is_some()
                        && attribute(xot, *node, ref_namespace, ref_local) == Some(style_name)
                })
                .count();
            let inheritors = element_children(xot, auto_root)
                .into_iter()
                .filter(|node| {
                    is_element(xot, *node, STYLE_NAMESPACE, "style")
                        && attribute(xot, *node, STYLE_NAMESPACE, "parent-style-name")
                            == Some(style_name)
                })
                .count();
            carriers + inheritors
        }
        StyleFamily::Table => {
            let (ref_namespace, ref_local) = StyleFamily::Table.reference();
            let carriers = xot
                .descendants(text_root)
                .filter(|node| {
                    is_element(xot, *node, TABLE_NAMESPACE, "table")
                        && attribute(xot, *node, ref_namespace, ref_local) == Some(style_name)
                })
                .count();
            let inheritors = element_children(xot, auto_root)
                .into_iter()
                .filter(|node| {
                    is_element(xot, *node, STYLE_NAMESPACE, "style")
                        && attribute(xot, *node, STYLE_NAMESPACE, "parent-style-name")
                            == Some(style_name)
                })
                .count();
            carriers + inheritors
        }
    }
}

fn ensure_properties_child(xot: &mut Xot, style: Node, props_local: &str) -> Result<Node> {
    if let Some(existing) = element_children(xot, style)
        .into_iter()
        .find(|node| is_element(xot, *node, STYLE_NAMESPACE, props_local))
    {
        return Ok(existing);
    }
    let ns = xot.add_namespace(STYLE_NAMESPACE);
    let name = xot.add_name_ns(props_local, ns);
    let node = xot.new_element(name);
    xot.append(style, node)
        .map_err(|_| style_error("XML_MUTATION_FAILED"))?;
    Ok(node)
}

fn apply_assignment(
    xot: &mut Xot,
    style: Node,
    assignment: &StylePropertyAssignment,
    family: StyleFamily,
) -> Result<()> {
    check_key_family(&assignment.property_key, family)?;
    let (props_local, attr_namespace, attr_local) = parse_property_key(&assignment.property_key)?;
    let props = ensure_properties_child(xot, style, &props_local)?;
    set_attribute(
        xot,
        props,
        attr_namespace,
        &attr_local,
        &assignment.property_value,
    );
    Ok(())
}

struct ParsedPart {
    xot: Xot,
    document: Node,
}

fn parse_part(bytes: &[u8], control: &ExecutionControl) -> Result<ParsedPart> {
    preflight_xml(bytes, control)?;
    let text = std::str::from_utf8(bytes).map_err(|_| style_error("XML_ENCODING_UNSUPPORTED"))?;
    let mut xot = Xot::new();
    let document = xot
        .parse(text)
        .map_err(|_| style_error("XML_TREE_PARSE_FAILED"))?;
    Ok(ParsedPart { xot, document })
}

fn serialize_part(part: &mut ParsedPart, control: &ExecutionControl) -> Result<Vec<u8>> {
    let output = crate::xml::serialize_tree_to_string(&part.xot, part.document)
        .map_err(|_| style_error("XML_SERIALIZE_FAILED"))?;
    preflight_xml(output.as_bytes(), control)?;
    Ok(output.into_bytes())
}

/// 對 content.xml＋styles.xml 套用單一樣式操作。
///
/// 回傳的 outcome 僅含被重寫的 part；未列出的 part 必須以原 bytes 保留
/// （package 層據此決定 raw-copy 範圍）。
pub fn mutate_style_operation(
    content_xml: &[u8],
    styles_xml: &[u8],
    operation: &StyleOperation,
    control: &ExecutionControl,
) -> Result<StyleMutationOutcome> {
    let mut content = parse_part(content_xml, control)?;
    let mut styles = parse_part(styles_xml, control)?;
    control.check()?;

    let text_root = find_descendant(&content.xot, content.document, OFFICE_NAMESPACE, "text")
        .ok_or_else(|| style_error("OPERATION_STYLE_TARGET_INVALID"))?;
    let auto_root = find_descendant(
        &content.xot,
        content.document,
        OFFICE_NAMESPACE,
        "automatic-styles",
    )
    .ok_or_else(|| style_error("OPERATION_STYLE_TARGET_INVALID"))?;
    let common_root = find_descendant(&styles.xot, styles.document, OFFICE_NAMESPACE, "styles")
        .ok_or_else(|| style_error("OPERATION_STYLE_TARGET_INVALID"))?;

    let mut report = StyleMutationReport {
        name: operation.name().to_owned(),
        operation_version: operation.version(),
        matched_target: String::new(),
        changed_part: String::new(),
        mode: String::new(),
        cow_style_name: None,
        target_postcondition: false,
    };
    let mut content_changed = false;
    let mut styles_changed = false;

    match operation {
        StyleOperation::SetNodeProperty {
            paragraph_path,
            expected_style_name,
            assignment,
        } => {
            let node = navigate_paragraph(&content.xot, text_root, paragraph_path)?;
            let family = landing_family(&content.xot, node)
                .ok_or_else(|| style_error("OPERATION_STYLE_TARGET_INVALID"))?;
            let (ref_namespace, ref_local) = family.reference();
            let current = attribute(&content.xot, node, ref_namespace, ref_local)
                .ok_or_else(|| style_error("OPERATION_STYLE_PRECONDITION_MISMATCH"))?;
            if current != expected_style_name {
                return Err(style_error("OPERATION_STYLE_PRECONDITION_MISMATCH"));
            }
            let in_auto =
                resolve_family_style(&content.xot, auto_root, expected_style_name, family)?;
            let users =
                style_user_count(&content.xot, text_root, auto_root, expected_style_name, family);
            if let (Some(style), 1) = (in_auto, users) {
                apply_assignment(&mut content.xot, style, assignment, family)?;
                report.mode = "in-place".to_owned();
            } else if !matches!(family, StyleFamily::Paragraph) {
                // ADR-0092 §2.3：`table-cell` 的 copy-on-write 是 **clone**——深複製
                // 原樣式除 `style:name` 外之全部屬性與全部子元素，不押消費端是否
                // 解析 automatic parent（§1.4）。解析不到 content automatic 樣式
                // （只在 styles.xml、或懸空）即 fail closed。
                //
                // ADR-0094 §2.3 第 2 點：條件自 `matches!(family,
                // StyleFamily::TableCell)` 改為「family ≠ paragraph」，`graphic`
                // 因而走同一臂——原樣式自帶之 `style:parent-style-name`（本母體
                // 3,040 例）隨深複製保留，且**不**新增指向原自動樣式的 parent
                // 連結。paragraph 的 `else` 臂（空殼＋parent 連結）一字不改。
                let original = in_auto.ok_or_else(|| style_error("OPERATION_STYLE_NOT_FOUND"))?;
                let cow_name = (1..=COW_LIMIT)
                    .map(|index| format!("{COW_PREFIX}{index}"))
                    .find(|candidate| {
                        !style_name_taken(
                            &content.xot,
                            auto_root,
                            &styles.xot,
                            common_root,
                            candidate,
                        )
                    })
                    .ok_or_else(|| style_error("OPERATION_STYLE_COW_EXHAUSTED"))?;
                let style = content.xot.clone_node(original);
                content
                    .xot
                    .append(auto_root, style)
                    .map_err(|_| style_error("XML_MUTATION_FAILED"))?;
                set_attribute(&mut content.xot, style, STYLE_NAMESPACE, "name", &cow_name);
                apply_assignment(&mut content.xot, style, assignment, family)?;
                set_attribute(&mut content.xot, node, ref_namespace, ref_local, &cow_name);
                report.mode = "copy-on-write".to_owned();
                report.cow_style_name = Some(cow_name);
            } else {
                // CoW：clone 為新 automatic style（parent 指向原樣式），僅目標重錨定。
                let cow_name = (1..=COW_LIMIT)
                    .map(|index| format!("{COW_PREFIX}{index}"))
                    .find(|candidate| {
                        find_paragraph_style(&content.xot, auto_root, candidate).is_none()
                            && find_paragraph_style(&styles.xot, common_root, candidate).is_none()
                    })
                    .ok_or_else(|| style_error("OPERATION_STYLE_COW_EXHAUSTED"))?;
                let ns = content.xot.add_namespace(STYLE_NAMESPACE);
                let style_name_id = content.xot.add_name_ns("style", ns);
                let style = content.xot.new_element(style_name_id);
                content
                    .xot
                    .append(auto_root, style)
                    .map_err(|_| style_error("XML_MUTATION_FAILED"))?;
                set_attribute(&mut content.xot, style, STYLE_NAMESPACE, "name", &cow_name);
                set_attribute(
                    &mut content.xot,
                    style,
                    STYLE_NAMESPACE,
                    "family",
                    "paragraph",
                );
                set_attribute(
                    &mut content.xot,
                    style,
                    STYLE_NAMESPACE,
                    "parent-style-name",
                    expected_style_name,
                );
                apply_assignment(&mut content.xot, style, assignment, family)?;
                set_attribute(
                    &mut content.xot,
                    node,
                    TEXT_NAMESPACE,
                    "style-name",
                    &cow_name,
                );
                report.mode = "copy-on-write".to_owned();
                report.cow_style_name = Some(cow_name);
            }
            report.matched_target = format!(
                "paragraph-path:{}",
                paragraph_path
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("/")
            );
            report.changed_part = "content.xml".to_owned();
            content_changed = true;
        }
        StyleOperation::SetStyleProperty {
            style_name,
            assignment,
        } => {
            report.matched_target = format!("style:{style_name}");
            report.mode = "style-definition".to_owned();
            if let Some(style) = resolve_paragraph_style(&content.xot, auto_root, style_name)? {
                apply_assignment(&mut content.xot, style, assignment, StyleFamily::Paragraph)?;
                report.changed_part = "content.xml".to_owned();
                content_changed = true;
            } else if let Some(style) =
                resolve_paragraph_style(&styles.xot, common_root, style_name)?
            {
                apply_assignment(&mut styles.xot, style, assignment, StyleFamily::Paragraph)?;
                report.changed_part = "styles.xml".to_owned();
                styles_changed = true;
            } else {
                return Err(style_error("OPERATION_STYLE_NOT_FOUND"));
            }
        }
        StyleOperation::CreateParagraphStyle {
            style_name,
            parent_style_name,
            properties,
        } => {
            if find_paragraph_style(&content.xot, auto_root, style_name).is_some()
                || find_paragraph_style(&styles.xot, common_root, style_name).is_some()
            {
                return Err(style_error("OPERATION_STYLE_ALREADY_EXISTS"));
            }
            if properties.is_empty() {
                return Err(style_error("OPERATION_STYLE_KEY_UNSUPPORTED"));
            }
            let ns = styles.xot.add_namespace(STYLE_NAMESPACE);
            let style_name_id = styles.xot.add_name_ns("style", ns);
            let style = styles.xot.new_element(style_name_id);
            styles
                .xot
                .append(common_root, style)
                .map_err(|_| style_error("XML_MUTATION_FAILED"))?;
            set_attribute(&mut styles.xot, style, STYLE_NAMESPACE, "name", style_name);
            set_attribute(
                &mut styles.xot,
                style,
                STYLE_NAMESPACE,
                "family",
                "paragraph",
            );
            if let Some(parent) = parent_style_name {
                set_attribute(
                    &mut styles.xot,
                    style,
                    STYLE_NAMESPACE,
                    "parent-style-name",
                    parent,
                );
            }
            for assignment in properties {
                apply_assignment(&mut styles.xot, style, assignment, StyleFamily::Paragraph)?;
            }
            report.matched_target = format!("style-catalog:{style_name}");
            report.changed_part = "styles.xml".to_owned();
            report.mode = "create".to_owned();
            styles_changed = true;
        }
        StyleOperation::ReanchorParagraph {
            paragraph_path,
            expected_style_name,
            style_name,
        } => {
            let node = navigate_paragraph(&content.xot, text_root, paragraph_path)?;
            // ADR-0094 §2.1 第 6 點：`reanchor_paragraph_style` 之落點限
            // paragraph family。共用導航器（`navigate_paragraph()`）的受理面是
            // **兩個操作**的受理面，故 `set_style_properties` 每擴一個落點，
            // reanchor 就連帶多受理一個；此圍欄住 reanchor 自己的臂，不動共用
            // 導航器對 `set_style_properties` 的受理面。
            //
            // **必須在任何前置條件讀取之前**：`table:table-cell` 位址自
            // ADR-0092 落地（`55bf25b3`）起會走到儲存格、再於下一行讀
            // `text:style-name` 時失敗而回 `OPERATION_STYLE_PRECONDITION_MISMATCH`
            // （§2.10 第 8 項之量測）。本圍欄把 frame 與 cell 兩種位址一併復原
            // 為 v3 於 `55bf25b3` 之前的結局 `OPERATION_STYLE_TARGET_INVALID`
            // （§2.6 第 14 列）；復原到既有契約不是受理面擴張，故版本維持 3。
            if !matches!(
                landing_family(&content.xot, node),
                Some(StyleFamily::Paragraph)
            ) {
                return Err(style_error("OPERATION_STYLE_TARGET_INVALID"));
            }
            let current = attribute(&content.xot, node, TEXT_NAMESPACE, "style-name")
                .ok_or_else(|| style_error("OPERATION_STYLE_PRECONDITION_MISMATCH"))?;
            if current != expected_style_name {
                return Err(style_error("OPERATION_STYLE_PRECONDITION_MISMATCH"));
            }
            if find_paragraph_style(&content.xot, auto_root, style_name).is_none()
                && find_paragraph_style(&styles.xot, common_root, style_name).is_none()
            {
                return Err(style_error("OPERATION_STYLE_NOT_FOUND"));
            }
            set_attribute(
                &mut content.xot,
                node,
                TEXT_NAMESPACE,
                "style-name",
                style_name,
            );
            report.matched_target = format!(
                "paragraph-path:{}",
                paragraph_path
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("/")
            );
            report.changed_part = "content.xml".to_owned();
            report.mode = "reanchor".to_owned();
            content_changed = true;
        }
    }

    control.check()?;
    let content_bytes = content_changed
        .then(|| serialize_part(&mut content, control))
        .transpose()?;
    let styles_bytes = styles_changed
        .then(|| serialize_part(&mut styles, control))
        .transpose()?;

    verify_postcondition(
        content_bytes.as_deref().unwrap_or(content_xml),
        styles_bytes.as_deref().unwrap_or(styles_xml),
        operation,
        &report,
        control,
    )?;
    report.target_postcondition = true;

    Ok(StyleMutationOutcome {
        content_bytes,
        styles_bytes,
        report,
    })
}

/// reload 複驗：以輸出 bytes 重新解析，確認意圖狀態存在。
fn verify_postcondition(
    content_xml: &[u8],
    styles_xml: &[u8],
    operation: &StyleOperation,
    report: &StyleMutationReport,
    control: &ExecutionControl,
) -> Result<()> {
    let content = parse_part(content_xml, control)?;
    let styles = parse_part(styles_xml, control)?;
    let text_root = find_descendant(&content.xot, content.document, OFFICE_NAMESPACE, "text")
        .ok_or_else(|| style_error("OPERATION_POSTCONDITION_FAILED"))?;
    let auto_root = find_descendant(
        &content.xot,
        content.document,
        OFFICE_NAMESPACE,
        "automatic-styles",
    )
    .ok_or_else(|| style_error("OPERATION_POSTCONDITION_FAILED"))?;
    let common_root = find_descendant(&styles.xot, styles.document, OFFICE_NAMESPACE, "styles")
        .ok_or_else(|| style_error("OPERATION_POSTCONDITION_FAILED"))?;

    let assignment_present = |xot: &Xot, style: Node, assignment: &StylePropertyAssignment| {
        let Ok((props_local, attr_namespace, attr_local)) =
            parse_property_key(&assignment.property_key)
        else {
            return false;
        };
        element_children(xot, style).into_iter().any(|child| {
            is_element(xot, child, STYLE_NAMESPACE, &props_local)
                && attribute(xot, child, attr_namespace, &attr_local)
                    == Some(assignment.property_value.as_str())
        })
    };
    let ok = match operation {
        StyleOperation::SetNodeProperty {
            paragraph_path,
            expected_style_name,
            assignment,
        } => {
            let Ok(node) = navigate_paragraph(&content.xot, text_root, paragraph_path) else {
                return Err(style_error("OPERATION_POSTCONDITION_FAILED"));
            };
            let Some(family) = landing_family(&content.xot, node) else {
                return Err(style_error("OPERATION_POSTCONDITION_FAILED"));
            };
            let (ref_namespace, ref_local) = family.reference();
            let anchored = attribute(&content.xot, node, ref_namespace, ref_local);
            let style_name = report
                .cow_style_name
                .as_deref()
                .unwrap_or(expected_style_name);
            anchored == Some(style_name)
                && resolve_family_style(&content.xot, auto_root, style_name, family)?
                    .is_some_and(|style| assignment_present(&content.xot, style, assignment))
        }
        StyleOperation::SetStyleProperty {
            style_name,
            assignment,
        } => {
            let (xot, container) = if report.changed_part == "content.xml" {
                (&content.xot, auto_root)
            } else {
                (&styles.xot, common_root)
            };
            resolve_paragraph_style(xot, container, style_name)?
                .is_some_and(|style| assignment_present(xot, style, assignment))
        }
        StyleOperation::CreateParagraphStyle {
            style_name,
            properties,
            ..
        } => resolve_paragraph_style(&styles.xot, common_root, style_name)?.is_some_and(|style| {
            properties
                .iter()
                .all(|assignment| assignment_present(&styles.xot, style, assignment))
        }),
        StyleOperation::ReanchorParagraph {
            paragraph_path,
            style_name,
            ..
        } => navigate_paragraph(&content.xot, text_root, paragraph_path).is_ok_and(|node| {
            attribute(&content.xot, node, TEXT_NAMESPACE, "style-name") == Some(style_name)
        }),
    };
    if ok {
        Ok(())
    } else {
        Err(style_error("OPERATION_POSTCONDITION_FAILED"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTENT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" office:version="1.4"><office:automatic-styles><style:style style:name="P1" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:text-align="center"/></style:style></office:automatic-styles><office:body><office:text><text:h text:style-name="Heading_20_1" text:outline-level="1">標題</text:h><text:p text:style-name="P1">自動樣式段</text:p><text:p text:style-name="Standard">共用一</text:p><text:p text:style-name="Standard">共用二</text:p></office:text></office:body></office:document-content>"#;

    const STYLES: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-styles xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" office:version="1.4"><office:styles><style:style style:name="Standard" style:family="paragraph"><style:paragraph-properties fo:margin-bottom="0.247cm"/></style:style><style:style style:name="Heading_20_1" style:family="paragraph" style:parent-style-name="Standard"><style:text-properties fo:font-weight="bold"/></style:style></office:styles></office:document-styles>"#;

    fn control() -> ExecutionControl {
        ExecutionControl::new(std::time::Duration::from_secs(30))
    }

    fn assignment(key: &str, value: &str) -> StylePropertyAssignment {
        StylePropertyAssignment {
            property_key: key.to_owned(),
            property_value: value.to_owned(),
        }
    }

    fn run(operation: &StyleOperation) -> StyleMutationOutcome {
        mutate_style_operation(CONTENT.as_bytes(), STYLES.as_bytes(), operation, &control())
            .expect("operation should succeed")
    }

    fn code_of(operation: &StyleOperation) -> String {
        mutate_style_operation(CONTENT.as_bytes(), STYLES.as_bytes(), operation, &control())
            .expect_err("operation should fail")
            .diagnostic()
            .code
            .clone()
    }

    #[test]
    fn 未共用automatic樣式原地改() {
        let outcome = run(&StyleOperation::SetNodeProperty {
            paragraph_path: vec![1],
            expected_style_name: "P1".to_owned(),
            assignment: assignment("style:paragraph-properties/fo:text-align", "left"),
        });
        assert_eq!(outcome.report.mode, "in-place");
        assert!(outcome.styles_bytes.is_none());
        let content = String::from_utf8(outcome.content_bytes.unwrap()).unwrap();
        assert!(content.contains(r#"fo:text-align="left""#));
        assert!(!content.contains("P7OP"));
    }

    #[test]
    fn 共用common樣式走copy_on_write且僅目標重錨定() {
        let outcome = run(&StyleOperation::SetNodeProperty {
            paragraph_path: vec![2],
            expected_style_name: "Standard".to_owned(),
            assignment: assignment("style:text-properties/fo:font-weight", "bold"),
        });
        assert_eq!(outcome.report.mode, "copy-on-write");
        assert_eq!(outcome.report.cow_style_name.as_deref(), Some("P7OP1"));
        assert!(outcome.styles_bytes.is_none());
        let content = String::from_utf8(outcome.content_bytes.unwrap()).unwrap();
        assert_eq!(content.matches(r#"text:style-name="P7OP1""#).count(), 1);
        // 另一個 Standard 使用者不受影響
        assert_eq!(content.matches(r#"text:style-name="Standard""#).count(), 1);
    }

    #[test]
    fn style模式直接改common定義() {
        let outcome = run(&StyleOperation::SetStyleProperty {
            style_name: "Standard".to_owned(),
            assignment: assignment("style:paragraph-properties/fo:margin-bottom", "0.3cm"),
        });
        assert_eq!(outcome.report.mode, "style-definition");
        assert_eq!(outcome.report.changed_part, "styles.xml");
        assert!(outcome.content_bytes.is_none());
        let styles = String::from_utf8(outcome.styles_bytes.unwrap()).unwrap();
        assert!(styles.contains(r#"fo:margin-bottom="0.3cm""#));
    }

    #[test]
    fn create寫入styles並拒絕同名() {
        let operation = StyleOperation::CreateParagraphStyle {
            style_name: "Callout".to_owned(),
            parent_style_name: Some("Standard".to_owned()),
            properties: vec![assignment(
                "style:paragraph-properties/fo:margin-left",
                "0.8cm",
            )],
        };
        let outcome = run(&operation);
        assert_eq!(outcome.report.changed_part, "styles.xml");
        let styles = String::from_utf8(outcome.styles_bytes.unwrap()).unwrap();
        assert!(styles.contains(r#"style:name="Callout""#));

        let duplicate = StyleOperation::CreateParagraphStyle {
            style_name: "Standard".to_owned(),
            parent_style_name: None,
            properties: vec![assignment(
                "style:paragraph-properties/fo:margin-left",
                "1cm",
            )],
        };
        assert_eq!(code_of(&duplicate), "OPERATION_STYLE_ALREADY_EXISTS");
    }

    #[test]
    fn reanchor改指既有樣式並拒絕不存在者() {
        let outcome = run(&StyleOperation::ReanchorParagraph {
            paragraph_path: vec![2],
            expected_style_name: "Standard".to_owned(),
            style_name: "Heading_20_1".to_owned(),
        });
        assert_eq!(outcome.report.mode, "reanchor");
        let content = String::from_utf8(outcome.content_bytes.unwrap()).unwrap();
        assert_eq!(
            content.matches(r#"text:style-name="Heading_20_1""#).count(),
            2
        );

        let missing = StyleOperation::ReanchorParagraph {
            paragraph_path: vec![2],
            expected_style_name: "Standard".to_owned(),
            style_name: "沒有這個".to_owned(),
        };
        assert_eq!(code_of(&missing), "OPERATION_STYLE_NOT_FOUND");
    }

    #[test]
    fn 前置條件不符與位址錯誤fail_closed() {
        let mismatch = StyleOperation::SetNodeProperty {
            paragraph_path: vec![2],
            expected_style_name: "P1".to_owned(),
            assignment: assignment("style:paragraph-properties/fo:text-align", "left"),
        };
        assert_eq!(code_of(&mismatch), "OPERATION_STYLE_PRECONDITION_MISMATCH");

        let out_of_range = StyleOperation::SetNodeProperty {
            paragraph_path: vec![9],
            expected_style_name: "P1".to_owned(),
            assignment: assignment("style:paragraph-properties/fo:text-align", "left"),
        };
        assert_eq!(code_of(&out_of_range), "OPERATION_STYLE_TARGET_INVALID");

        let bad_key = StyleOperation::SetStyleProperty {
            style_name: "Standard".to_owned(),
            assignment: assignment("style:paragraph-properties/xlink:href", "x"),
        };
        assert_eq!(code_of(&bad_key), "OPERATION_STYLE_KEY_UNSUPPORTED");
    }

    /// ADR-0091 §2.2 第 2 點／§4.8：**表列位址不被樣式操作受理**。
    ///
    /// 投影自 ADR-0091 起產出 `table:table-row`／`table:table-column` 位址，
    /// 而樣式操作的落點述詞仍是「必須是 `text:p` 或 `text:h`」。§2.2 第 2 點
    /// 自陳該行為「現無測試釘住」（先前只釘了索引越界那一臂）；本測試把它
    /// 變成可檢查的性質，其紅案是「有人把圍欄拆了」。
    ///
    /// **四個落點而不是兩個**（§4.8 `T-0091-1`）：產品規則是一條對**所有**元素
    /// 的述詞。只課表列一種時，一個把述詞換成「只拒 `table:table-row`」的落地
    /// 什麼都不會轉紅——`text:list` 是非段落、非表列的第三種落點，把那個特判
    /// 關掉。**綠側兩個也是條件的一部分**：沒有它們，「回圍欄碼」可能只是因為
    /// 導航對這份文件一律失敗；`text:h` 另使「只認 `text:p`」的落地轉紅。
    ///
    /// 位址與 host 側的 `SYN-ROW-TARGET.odt` 同形（§4.8）：`office:text` 的第 0
    /// 個元素子節點是 `text:sequence-decls`，故表格在 `1`、表列在 `1/1`、
    /// 其後的段落在 `2`、清單在 `3`、標題在 `4`。
    #[test]
    #[allow(non_snake_case)] // 判準 8／11 之測試名由 ADR-0091 §4.8 逐字指名
    fn adr0091_表列路徑回OPERATION_STYLE_TARGET_INVALID() {
        const TABLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:table:1.0";
        const FENCE_CONTENT: &str = concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<office:document-content"#,
            r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
            r#" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#,
            r#" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0""#,
            r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
            r#" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0""#,
            r#" office:version="1.4"><office:automatic-styles/><office:body><office:text>"#,
            r#"<text:sequence-decls/>"#,
            r#"<table:table><table:table-column table:style-name="co1"/>"#,
            r#"<table:table-row table:style-name="ro1"><table:table-cell>"#,
            r#"<text:p text:style-name="P1">x</text:p>"#,
            r#"</table:table-cell></table:table-row></table:table>"#,
            r#"<text:p text:style-name="P1">after</text:p>"#,
            r#"<text:list text:style-name="L1"><text:list-item>"#,
            r#"<text:p text:style-name="P1">item</text:p>"#,
            r#"</text:list-item></text:list>"#,
            r#"<text:h text:style-name="P1" text:outline-level="1">head</text:h>"#,
            r#"</office:text></office:body></office:document-content>"#,
        );

        let part = parse_part(FENCE_CONTENT.as_bytes(), &control()).expect("content 可解析");
        let text_root = find_descendant(&part.xot, part.document, OFFICE_NAMESPACE, "text")
            .expect("office:text 存在");
        let at = |path: &[usize]| -> Node {
            let mut current = text_root;
            for index in path {
                current = element_children(&part.xot, current)[*index];
            }
            current
        };

        // 先確認四個落點確實是所宣稱的元素——否則 `Err` 可能只是索引越界，
        // 而 `Ok` 可能落在別的段落上。
        assert!(is_element(
            &part.xot,
            at(&[1, 1]),
            TABLE_NAMESPACE,
            "table-row"
        ));
        assert!(is_element(&part.xot, at(&[3]), TEXT_NAMESPACE, "list"));
        assert!(is_element(&part.xot, at(&[2]), TEXT_NAMESPACE, "p"));
        assert!(is_element(&part.xot, at(&[4]), TEXT_NAMESPACE, "h"));

        // 被拒的兩個：碼必須是圍欄碼本身。
        for (label, path) in [("table:table-row", vec![1usize, 1]), ("text:list", vec![3])] {
            let error = navigate_paragraph(&part.xot, text_root, &path)
                .expect_err(&format!("{label} 落點必須被拒"));
            assert_eq!(
                error.diagnostic().code,
                "OPERATION_STYLE_TARGET_INVALID",
                "{label}"
            );
        }

        // 被受理的兩個：回到的就是那個段落／標題。
        for (label, path, local) in [("text:p", vec![2usize], "p"), ("text:h", vec![4usize], "h")] {
            let node = navigate_paragraph(&part.xot, text_root, &path)
                .unwrap_or_else(|_| panic!("{label} 落點必須被受理"));
            assert!(
                is_element(&part.xot, node, TEXT_NAMESPACE, local),
                "{label}"
            );
        }
    }

    // --- ADR-0092 §2.8：`table-cell` 合成 fixture 與其配方 ------------------
    //
    // 這些是**操作 fixture，不是投影 fixture**：不經
    // `tools/build_projection_fixtures.py` 產生，亦不動
    // `fixtures/p7/projection/fixtures-lock.json`。配方就是下面這幾個建構
    // 函式，與既有的 `CONTENT`／`STYLES` 同住本測試模組（§3.1 之落地站點列）。
    //
    // 位址以 `office:text` 之**元素子節點**索引計，第 0 個固定是
    // `text:sequence-decls`，故本文自 1 起——與 host 側之合成 fixture 同形。

    const TABLE_NS: &str = "urn:oasis:names:tc:opendocument:xmlns:table:1.0";

    const PARA_P1: &str = concat!(
        r#"<style:style style:name="P1" style:family="paragraph">"#,
        r#"<style:paragraph-properties fo:margin-left="1in"/></style:style>"#,
    );
    const COL_CO1: &str = concat!(
        r#"<style:style style:name="CO1" style:family="table-column">"#,
        r#"<style:table-column-properties style:column-width="2in"/></style:style>"#,
    );
    const ROW_RO1: &str = concat!(
        r#"<style:style style:name="RO1" style:family="table-row">"#,
        r#"<style:table-row-properties style:row-height="0.5in"/></style:style>"#,
    );
    const LEAD: &str = r#"<text:p text:style-name="P1">lead</text:p>"#;
    const COLUMN: &str = r#"<table:table-column table:style-name="CO1"/>"#;

    fn cell_content(automatic: &str, body: &str) -> String {
        format!(
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8"?>"#,
                r#"<office:document-content"#,
                r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
                r#" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#,
                r#" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0""#,
                r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
                r#" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0""#,
                r#" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0""#,
                r#" xmlns:number="urn:oasis:names:tc:opendocument:xmlns:datastyle:1.0""#,
                r#" office:version="1.4">"#,
                r#"<office:automatic-styles>{}</office:automatic-styles>"#,
                r#"<office:body><office:text><text:sequence-decls/>{}"#,
                r#"</office:text></office:body></office:document-content>"#,
            ),
            automatic, body
        )
    }

    fn cell_styles(common: &str, automatic: &str) -> String {
        format!(
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8"?>"#,
                r#"<office:document-styles"#,
                r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
                r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
                r#" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0""#,
                r#" office:version="1.4">"#,
                r#"<office:styles>{}</office:styles>"#,
                r#"<office:automatic-styles>{}</office:automatic-styles>"#,
                r#"</office:document-styles>"#,
            ),
            common, automatic
        )
    }

    fn cell_style(name: &str, background: &str) -> String {
        format!(
            concat!(
                r#"<style:style style:name="{}" style:family="table-cell">"#,
                r#"<style:table-cell-properties fo:background-color="{}"/></style:style>"#,
            ),
            name, background
        )
    }

    fn paragraph_style(name: &str, margin: &str) -> String {
        format!(
            concat!(
                r#"<style:style style:name="{}" style:family="paragraph">"#,
                r#"<style:paragraph-properties fo:margin-left="{}"/></style:style>"#,
            ),
            name, margin
        )
    }

    fn cell(style_name: Option<&str>, extra: &str) -> String {
        let anchor = style_name.map_or_else(String::new, |name| {
            format!(r#" table:style-name="{name}""#)
        });
        format!(r#"<table:table-cell{anchor}{extra}><text:p>x</text:p></table:table-cell>"#)
    }

    fn covered_cell(style_name: &str) -> String {
        format!(
            concat!(
                r#"<table:covered-table-cell table:style-name="{}">"#,
                r#"<text:p>c</text:p></table:covered-table-cell>"#,
            ),
            style_name
        )
    }

    fn row(cells: &str) -> String {
        format!(r#"<table:table-row table:style-name="RO1">{cells}</table:table-row>"#)
    }

    fn table(columns: &str, rows: &str) -> String {
        format!(r#"<table:table table:name="T1">{columns}{rows}</table:table>"#)
    }

    /// 兩欄一列的表格，其後接一個本文段落；`automatic` 為 content 自動樣式。
    fn one_row_table(automatic: &str, cells: &str) -> String {
        cell_content(
            automatic,
            &format!("{LEAD}{}", table(&format!("{COLUMN}{COLUMN}"), &row(cells))),
        )
    }

    fn set_cell(path: Vec<usize>, expected: &str, key: &str, value: &str) -> StyleOperation {
        StyleOperation::SetNodeProperty {
            paragraph_path: path,
            expected_style_name: expected.to_owned(),
            assignment: assignment(key, value),
        }
    }

    fn run_on(content: &str, styles: &str, operation: &StyleOperation) -> StyleMutationOutcome {
        mutate_style_operation(content.as_bytes(), styles.as_bytes(), operation, &control())
            .expect("operation should succeed")
    }

    fn code_on(content: &str, styles: &str, operation: &StyleOperation) -> String {
        mutate_style_operation(content.as_bytes(), styles.as_bytes(), operation, &control())
            .expect_err("operation should fail")
            .diagnostic()
            .code
            .clone()
    }

    fn changed_content(outcome: &StyleMutationOutcome) -> String {
        String::from_utf8(
            outcome
                .content_bytes
                .clone()
                .expect("content.xml 被宣告重寫"),
        )
        .expect("UTF-8")
    }

    /// 指派固定用背景色，故「原定義逐 byte 未改」之比對不會被值域巧合掩蓋。
    const CELL_KEY: &str = "style:table-cell-properties/fo:background-color";
    const CELL_VALUE: &str = "#ffff00";

    /// ADR-0092 §2.1 第 2 點／§2.6 第 1 列：`table:table-cell` **以外**的表族
    /// 落點維持被拒。
    ///
    /// 與 `adr0091_表列路徑回OPERATION_STYLE_TARGET_INVALID` **並列**而不取代
    /// 它：那個測試釘的是 `table:table-row`／`text:list`，本測試補
    /// `table:covered-table-cell`／`table:table-column`／`table:table` 三個。
    ///
    /// **綠側是條件的一部分**：兩個儲存格落點必須被受理且回到的就是那個
    /// 儲存格，否則「回圍欄碼」可能只是導航對這份文件一律失敗。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0092 §4.13 第 1 條逐字指名
    fn adr0092_儲存格落點之三個拒絕碼() {
        let automatic = format!(
            "{PARA_P1}{COL_CO1}{ROW_RO1}{}{}",
            cell_style("CE1", "#eeeeee"),
            cell_style("CE2", "#aaaaaa")
        );
        let body = format!(
            "{LEAD}{}",
            table(
                &format!("{COLUMN}{COLUMN}"),
                &format!(
                    "{}{}",
                    row(&format!(
                        "{}{}",
                        cell(
                            Some("CE1"),
                            r#" table:number-columns-spanned="2" table:number-rows-spanned="1""#
                        ),
                        covered_cell("CE1")
                    )),
                    row(&format!("{}{}", cell(Some("CE2"), ""), cell(None, "")))
                )
            )
        );
        let content = cell_content(&automatic, &body);
        let styles = cell_styles("", "");

        let part = parse_part(content.as_bytes(), &control()).expect("content 可解析");
        let text_root = find_descendant(&part.xot, part.document, OFFICE_NAMESPACE, "text")
            .expect("office:text 存在");
        let at = |path: &[usize]| -> Node {
            let mut current = text_root;
            for index in path {
                current = element_children(&part.xot, current)[*index];
            }
            current
        };

        // 先確認每個落點確實是所宣稱的元素——否則 `Err` 可能只是索引越界。
        assert!(is_element(&part.xot, at(&[2]), TABLE_NS, "table"));
        assert!(is_element(&part.xot, at(&[2, 0]), TABLE_NS, "table-column"));
        assert!(is_element(
            &part.xot,
            at(&[2, 2, 1]),
            TABLE_NS,
            "covered-table-cell"
        ));
        assert!(is_element(&part.xot, at(&[2, 2, 0]), TABLE_NS, "table-cell"));
        assert!(is_element(&part.xot, at(&[2, 3, 0]), TABLE_NS, "table-cell"));

        for (label, path) in [
            ("table:covered-table-cell", vec![2usize, 2, 1]),
            ("table:table-column", vec![2usize, 0]),
        ] {
            let error = navigate_paragraph(&part.xot, text_root, &path)
                .expect_err(&format!("{label} 落點必須被拒"));
            assert_eq!(
                error.diagnostic().code,
                "OPERATION_STYLE_TARGET_INVALID",
                "{label}"
            );
            // 整條操作也必須回同一個碼，而不是在更後面的某處失敗。
            assert_eq!(
                code_on(
                    &content,
                    &styles,
                    &set_cell(path, "CE1", CELL_KEY, CELL_VALUE)
                ),
                "OPERATION_STYLE_TARGET_INVALID",
                "{label}"
            );
        }

        // 綠側：兩個儲存格落點被受理，且 family 判為 `table-cell`。
        for path in [vec![2usize, 2, 0], vec![2usize, 3, 0]] {
            let node = navigate_paragraph(&part.xot, text_root, &path).expect("儲存格必須被受理");
            assert!(is_element(&part.xot, node, TABLE_NS, "table-cell"));
            assert_eq!(
                landing_family(&part.xot, node),
                Some(StyleFamily::TableCell)
            );
        }
        assert_eq!(
            run_on(
                &content,
                &styles,
                &set_cell(vec![2, 3, 0], "CE2", CELL_KEY, CELL_VALUE)
            )
            .report
            .mode,
            "in-place"
        );
    }

    /// ADR-0092 §2.3／§2.6 第 6 列／§2.8 主案：兩個儲存格共用一個 content
    /// 自動樣式時**必走 clone**，且原定義**逐 byte 未改**。
    ///
    /// clone 是深複製而非「空殼＋parent 連結」（§1.4：共用 automatic 樣式作
    /// parent 這一臂沒有消費端證據），故新樣式**不得**帶指向原樣式的
    /// `style:parent-style-name`。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0092 §4.13 第 1 條逐字指名
    fn adr0092_共用儲存格樣式走clone且原定義逐byte不變() {
        let definition = cell_style("CE1", "#eeeeee");
        let automatic = format!("{PARA_P1}{COL_CO1}{ROW_RO1}{definition}");
        let content = one_row_table(
            &automatic,
            &format!("{}{}", cell(Some("CE1"), ""), cell(Some("CE1"), "")),
        );
        let styles = cell_styles("", "");

        let outcome = run_on(
            &content,
            &styles,
            &set_cell(vec![2, 2, 0], "CE1", CELL_KEY, CELL_VALUE),
        );
        assert_eq!(outcome.report.mode, "copy-on-write");
        assert_eq!(outcome.report.cow_style_name.as_deref(), Some("P7OP1"));
        assert!(outcome.styles_bytes.is_none());
        assert_eq!(outcome.report.changed_part, "content.xml");

        let after = changed_content(&outcome);
        // 原定義逐 byte 未改：輸入寫下的那段字面仍原樣出現在輸出裡。
        assert!(
            after.contains(&definition),
            "原 CE1 定義被改動：{after}"
        );
        // 新樣式：table-cell family、帶指派、**不**帶 parent 連結。
        assert!(after.contains(&format!(
            "{}{}",
            r#"<style:style style:name="P7OP1" style:family="table-cell">"#,
            r##"<style:table-cell-properties fo:background-color="#ffff00"/></style:style>"##
        )));
        assert!(!after.contains("style:parent-style-name"));
        // 只有目標儲存格重錨定。
        assert_eq!(after.matches(r#"table:style-name="P7OP1""#).count(), 1);
        assert_eq!(after.matches(r#"table:style-name="CE1""#).count(), 1);
    }

    /// §2.6 第 2 列：儲存格無 `table:style-name`、或 `expected_style_name`
    /// 不等，皆 fail closed。**不新增「為裸儲存格建樣式」之路徑。**
    #[test]
    fn 儲存格無樣式名或前置條件不符fail_closed() {
        let automatic = format!("{PARA_P1}{COL_CO1}{ROW_RO1}{}", cell_style("CE1", "#eeeeee"));
        let content = one_row_table(
            &automatic,
            &format!("{}{}", cell(None, ""), cell(Some("CE1"), "")),
        );
        let styles = cell_styles("", "");

        assert_eq!(
            code_on(
                &content,
                &styles,
                &set_cell(vec![2, 2, 0], "CE1", CELL_KEY, CELL_VALUE)
            ),
            "OPERATION_STYLE_PRECONDITION_MISMATCH"
        );
        assert_eq!(
            code_on(
                &content,
                &styles,
                &set_cell(vec![2, 2, 1], "不是這個", CELL_KEY, CELL_VALUE)
            ),
            "OPERATION_STYLE_PRECONDITION_MISMATCH"
        );
        // 綠側：同一份 fixture 上，名字對得上的那個儲存格是走得通的。
        assert_eq!(
            run_on(
                &content,
                &styles,
                &set_cell(vec![2, 2, 1], "CE1", CELL_KEY, CELL_VALUE)
            )
            .report
            .mode,
            "in-place"
        );
    }

    /// §2.3 第 1 點第三分支／§2.6 第 3 列：樣式名只在 styles.xml
    /// `office:styles`、只在 styles.xml `office:automatic-styles`、或懸空，
    /// 三者皆 `OPERATION_STYLE_NOT_FOUND`——**不**走 paragraph 的
    /// 「parent 指向 common style」分支。
    #[test]
    fn 儲存格樣式僅在styles或懸空即not_found() {
        let automatic = format!("{PARA_P1}{COL_CO1}{ROW_RO1}");
        let content = cell_content(
            &automatic,
            &format!(
                "{LEAD}{}",
                table(
                    &format!("{COLUMN}{COLUMN}{COLUMN}"),
                    &row(&format!(
                        "{}{}{}",
                        cell(Some("COMMONCELL"), ""),
                        cell(Some("STYLESAUTO"), ""),
                        cell(Some("GHOST"), "")
                    ))
                )
            ),
        );
        let styles = cell_styles(
            &cell_style("COMMONCELL", "#dddddd"),
            &cell_style("STYLESAUTO", "#cccccc"),
        );

        for (index, name) in [(0usize, "COMMONCELL"), (1, "STYLESAUTO"), (2, "GHOST")] {
            // 三個 `table:table-column` 把該列推到索引 3。
            assert_eq!(
                code_on(
                    &content,
                    &styles,
                    &set_cell(vec![2, 3, index], name, CELL_KEY, CELL_VALUE)
                ),
                "OPERATION_STYLE_NOT_FOUND",
                "{name}"
            );
        }
    }

    /// §2.4／§2.6 第 4 列：`table-cell` 落點之鍵白名單。元素段限 OASIS
    /// `style:family="table-cell"` 允許的三個屬性元素、prefix 限 `fo`／`style`。
    ///
    /// 四個拒案各一：`loext:`（外來命名空間，寫入軸未登錄）、`svg:`、`text:`
    /// （兩者都在 `parse_property_key()` 的 prefix 表內，故只有 family 相依
    /// 白名單擋得住）、`style:graphic-properties`（元素段不在三者內）。
    ///
    /// **paragraph 落點之受理不變**：同樣的 `svg:`／`text:` 鍵在段落上仍受理。
    #[test]
    fn 儲存格鍵白名單只收三個屬性元素與兩個prefix() {
        let automatic = format!("{PARA_P1}{COL_CO1}{ROW_RO1}{}", cell_style("CE1", "#eeeeee"));
        let content = one_row_table(
            &automatic,
            &format!("{}{}", cell(Some("CE1"), ""), cell(None, "")),
        );
        let styles = cell_styles("", "");

        for key in [
            "style:table-cell-properties/loext:background-color",
            "style:table-cell-properties/svg:stroke-color",
            "style:table-cell-properties/text:display",
            "style:graphic-properties/fo:background-color",
        ] {
            assert_eq!(
                code_on(
                    &content,
                    &styles,
                    &set_cell(vec![2, 2, 0], "CE1", key, "#123456")
                ),
                "OPERATION_STYLE_KEY_UNSUPPORTED",
                "{key}"
            );
        }

        for key in [
            "style:table-cell-properties/fo:background-color",
            "style:table-cell-properties/style:vertical-align",
            "style:text-properties/fo:font-weight",
            "style:paragraph-properties/fo:text-align",
        ] {
            assert_eq!(
                run_on(
                    &content,
                    &styles,
                    &set_cell(vec![2, 2, 0], "CE1", key, "top")
                )
                .report
                .mode,
                "in-place",
                "{key}"
            );
        }

        // paragraph 落點：同一份 fixture 上，`svg:`／`text:` 與非白名單的
        // 元素段仍受理（§2.4 末條：paragraph 之鍵受理不變）。位址 1 是
        // `text:p`，其 `P1` 為單一使用者之 content 自動樣式。
        for key in [
            "style:text-properties/svg:stroke-color",
            "style:text-properties/text:display",
            "style:graphic-properties/fo:background-color",
        ] {
            assert_eq!(
                run_on(
                    &content,
                    &styles,
                    &StyleOperation::SetNodeProperty {
                        paragraph_path: vec![1],
                        expected_style_name: "P1".to_owned(),
                        assignment: assignment(key, "true"),
                    }
                )
                .report
                .mode,
                "in-place",
                "{key}"
            );
        }
    }

    /// §2.3 第 2 點／§2.6 第 5 列：`P7OP<n>` 之碰撞檢查跨**兩個 part**、
    /// **任一 family**。fixture 把 `P7OP1..49` 放在 content 的 `table-cell`、
    /// `P7OP50..98` 放在 content 的 `paragraph`、`P7OP99` 放在 styles.xml 的
    /// `office:styles`。
    ///
    /// 只查目標 family 的配置器會挑中 `P7OP50`；只查 content.xml 的會挑中
    /// `P7OP99`——第二個斷言即為此而設。
    #[test]
    fn cow名稱配置跨part跨family() {
        let occupied_cells: String = (1..50)
            .map(|index| cell_style(&format!("P7OP{index}"), "#f0f0f0"))
            .collect();
        let occupied_paragraphs: String = (50..99)
            .map(|index| paragraph_style(&format!("P7OP{index}"), "1in"))
            .collect();
        let automatic = format!(
            "{PARA_P1}{COL_CO1}{ROW_RO1}{}{occupied_cells}{occupied_paragraphs}",
            cell_style("CE1", "#eeeeee")
        );
        let content = one_row_table(
            &automatic,
            &format!("{}{}", cell(Some("CE1"), ""), cell(Some("CE1"), "")),
        );

        // 99 個全被佔用（其中一個在 styles.xml）⇒ 耗盡。
        assert_eq!(
            code_on(
                &content,
                &cell_styles(&paragraph_style("P7OP99", "1in"), ""),
                &set_cell(vec![2, 2, 0], "CE1", CELL_KEY, CELL_VALUE)
            ),
            "OPERATION_STYLE_COW_EXHAUSTED"
        );

        // 放掉 styles.xml 那一個 ⇒ 配到 `P7OP99`：1..49 之 table-cell 與
        // 50..98 之 paragraph 都被認定為佔用。
        let outcome = run_on(
            &content,
            &cell_styles("", ""),
            &set_cell(vec![2, 2, 0], "CE1", CELL_KEY, CELL_VALUE),
        );
        assert_eq!(outcome.report.cow_style_name.as_deref(), Some("P7OP99"));
    }

    /// §2.2／§2.6 第 6、7 列：使用者母體的三個消費者類別各自都能把臂從
    /// in-place 推成 clone。每一類都附**同形而少掉該消費者**的對照 fixture，
    /// 該對照必須走 in-place——漏計哪一類，哪一組斷言就轉紅。
    #[test]
    fn covered與default_cell與繼承者都算使用者() {
        let base = format!("{PARA_P1}{COL_CO1}{ROW_RO1}{}", cell_style("CE1", "#eeeeee"));
        let styles = cell_styles("", "");
        let lone = cell(Some("CE1"), "");
        let bare = cell(None, "");

        // (a) covered cell
        let with_covered = one_row_table(&base, &format!("{lone}{}", covered_cell("CE1")));
        let without_covered = one_row_table(&base, &format!("{lone}{bare}"));
        // (b) column 的 table:default-cell-style-name
        let default_column = r#"<table:table-column table:style-name="CO1" table:default-cell-style-name="CE1"/>"#;
        let with_default = cell_content(
            &base,
            &format!(
                "{LEAD}{}",
                table(
                    &format!("{default_column}{COLUMN}"),
                    &row(&format!("{lone}{bare}"))
                )
            ),
        );
        // (c) 繼承消費者：另一個 content 自動樣式以 CE1 為 parent
        let inheritor = concat!(
            r#"<style:style style:name="CE2" style:family="table-cell""#,
            r#" style:parent-style-name="CE1">"#,
            r#"<style:table-cell-properties fo:padding="0.1in"/></style:style>"#,
        );
        let with_inheritor = one_row_table(&format!("{base}{inheritor}"), &format!("{lone}{bare}"));

        for (label, content, expected) in [
            ("covered cell", &with_covered, "copy-on-write"),
            ("covered cell（對照）", &without_covered, "in-place"),
            ("default-cell-style-name", &with_default, "copy-on-write"),
            ("繼承消費者", &with_inheritor, "copy-on-write"),
        ] {
            let outcome = run_on(
                content,
                &styles,
                &set_cell(vec![2, 2, 0], "CE1", CELL_KEY, CELL_VALUE),
            );
            assert_eq!(outcome.report.mode, expected, "{label}");
            if expected == "copy-on-write" {
                // 走 clone 時原定義逐 byte 未改。
                assert!(
                    changed_content(&outcome).contains(&cell_style("CE1", "#eeeeee")),
                    "{label}"
                );
            }
        }
    }

    /// §2.6 第 7 列：恰一個使用者 ⇒ in-place，且**不產生新樣式**。
    #[test]
    fn 單一使用者儲存格原地改不產生新樣式() {
        let automatic = format!("{PARA_P1}{COL_CO1}{ROW_RO1}{}", cell_style("CE1", "#eeeeee"));
        let content = one_row_table(
            &automatic,
            &format!("{}{}", cell(Some("CE1"), ""), cell(None, "")),
        );
        let outcome = run_on(
            &content,
            &cell_styles("", ""),
            &set_cell(vec![2, 2, 0], "CE1", CELL_KEY, CELL_VALUE),
        );
        assert_eq!(outcome.report.mode, "in-place");
        assert!(outcome.report.cow_style_name.is_none());
        let after = changed_content(&outcome);
        assert!(!after.contains("P7OP"));
        assert!(after.contains(&format!(
            "{}{}",
            r#"<style:style style:name="CE1" style:family="table-cell">"#,
            r##"<style:table-cell-properties fo:background-color="#ffff00"/></style:style>"##
        )));
        assert_eq!(after.matches(r#"table:style-name="CE1""#).count(), 1);
    }

    /// §2.3 第 1 點／§2.6 第 8 列：clone 是**深複製**——除 `style:name` 外之
    /// 全部屬性（含 `style:parent-style-name`、`style:data-style-name`）與
    /// 全部子元素逐項保留。本母體 0 例，故此為 fixture 見證（§2.7 `R-7`）。
    #[test]
    fn clone深複製parent與data_style與全部子元素() {
        let definition = concat!(
            r#"<style:style style:name="CE1" style:family="table-cell""#,
            r#" style:parent-style-name="CELLBASE" style:data-style-name="N1">"#,
            r##"<style:table-cell-properties fo:background-color="#eeeeee"/>"##,
            r#"<style:paragraph-properties fo:text-align="end"/>"#,
            r#"<style:text-properties fo:font-weight="bold"/></style:style>"#,
        );
        let number_style = concat!(
            r#"<number:number-style style:name="N1">"#,
            r#"<number:number number:decimal-places="2" number:min-integer-digits="1"/>"#,
            r#"</number:number-style>"#,
        );
        let automatic = format!("{PARA_P1}{COL_CO1}{ROW_RO1}{number_style}{definition}");
        let content = one_row_table(
            &automatic,
            &format!("{}{}", cell(Some("CE1"), ""), cell(Some("CE1"), "")),
        );
        let styles = cell_styles(&cell_style("CELLBASE", "#bbbbbb"), "");

        let outcome = run_on(
            &content,
            &styles,
            &set_cell(
                vec![2, 2, 0],
                "CE1",
                "style:text-properties/fo:font-style",
                "italic",
            ),
        );
        assert_eq!(outcome.report.mode, "copy-on-write");
        let after = changed_content(&outcome);
        assert!(after.contains(definition), "原定義被改動：{after}");
        assert!(after.contains(concat!(
            r#"<style:style style:name="P7OP1" style:family="table-cell""#,
            r#" style:parent-style-name="CELLBASE" style:data-style-name="N1">"#,
            r##"<style:table-cell-properties fo:background-color="#eeeeee"/>"##,
            r#"<style:paragraph-properties fo:text-align="end"/>"#,
            r#"<style:text-properties fo:font-weight="bold" fo:font-style="italic"/>"#,
            r#"</style:style>"#,
        )));
    }

    /// §2.8 第二個追加案：`table-cell` 樣式與 `paragraph` 樣式同名時，
    /// family 相依的查找不得串名。兩個落點各改各的定義，另一個逐 byte 不動。
    #[test]
    fn 同名不同family的樣式不串名() {
        let paragraph_s1 = paragraph_style("S1", "1in");
        let cell_s1 = cell_style("S1", "#eeeeee");
        let automatic = format!("{paragraph_s1}{COL_CO1}{ROW_RO1}{cell_s1}");
        let body = format!(
            r#"<text:p text:style-name="S1">lead</text:p>{}"#,
            table(
                &format!("{COLUMN}{COLUMN}"),
                &row(&format!("{}{}", cell(Some("S1"), ""), cell(None, "")))
            )
        );
        let content = cell_content(&automatic, &body);
        let styles = cell_styles("", "");

        let from_cell = changed_content(&run_on(
            &content,
            &styles,
            &set_cell(vec![2, 2, 0], "S1", CELL_KEY, CELL_VALUE),
        ));
        assert!(from_cell.contains(&paragraph_s1), "paragraph S1 被改動");
        assert!(from_cell.contains(&cell_style("S1", "#ffff00")));

        let from_paragraph = changed_content(&run_on(
            &content,
            &styles,
            &StyleOperation::SetNodeProperty {
                paragraph_path: vec![1],
                expected_style_name: "S1".to_owned(),
                assignment: assignment("style:paragraph-properties/fo:margin-left", "2in"),
            },
        ));
        assert!(from_paragraph.contains(&cell_s1), "table-cell S1 被改動");
        assert!(from_paragraph.contains(&paragraph_style("S1", "2in")));
    }

    // --- ADR-0093 §2.8：同名重複之合成 fixture（§2.6 第 1–9 列）--------------
    //
    // 與上面 ADR-0092 那批同形：**操作 fixture 不是投影 fixture**，不經
    // `tools/build_projection_fixtures.py` 產生，亦不動任何 `*-lock.json` 的
    // `sets`（§2.8）。配方就是下面這幾個建構函式，與既有的 `CONTENT`／
    // `STYLES` 同住本測試模組（§3.1 之落地站點列第一行）。
    //
    // odf-core 回的是**內部碼** `TARGET_DUPLICATE`；公開碼
    // `OPERATION_TARGET_AMBIGUOUS`（測試名逐字指名者）由 `engine.rs` 的
    // `operation_failure()` 既有臂對映，該臂逐 byte 未動（§2.2 第 1 點）。
    const DUPLICATE_CODE: &str = "TARGET_DUPLICATE";

    /// 一個只放段落的 content.xml（`office:text` 的第 0 個元素子節點固定是
    /// `text:sequence-decls`，故本文段落在索引 1）。
    fn paragraph_content(automatic: &str, paragraphs: &str) -> String {
        cell_content(automatic, paragraphs)
    }

    fn paragraph_at(index: usize, expected: &str, margin: &str) -> StyleOperation {
        StyleOperation::SetNodeProperty {
            paragraph_path: vec![index],
            expected_style_name: expected.to_owned(),
            assignment: assignment("style:paragraph-properties/fo:margin-left", margin),
        }
    }

    /// §2.6 第 1–3 列：node 模式的落點解析在同一容器內同 family 同名定義
    /// ≥ 2 時 fail closed。
    ///
    /// 四種形狀（判準章 §4.3 的四份具名 fixture 同形）：`table:table-cell`
    /// 落點兩定義**內容相異**（第 1 列）、`text:p` 落點同形（第 2 列）、兩定義
    /// **逐屬性相同**（第 3 列，真實母體之形——§1.2 `M1` 的 2,736 組全部如此）、
    /// 以及三個定義（第 3 列的第二案）。
    ///
    /// **逐屬性相同者一樣拒**：§2.1 第 3 點與 §2.9 明文不造「相同則視為一」的
    /// 比較器——改其一即分裂，其餘讀者取哪一份本 repo 無證據。
    ///
    /// **clone 臂也拒**：最後一組把同名的儲存格樣式給兩個儲存格用，v4 會走
    /// clone 並回 `success`，v5 在臂之決定**之前**就擋掉（§2.1 第 3 點末句）。
    ///
    /// **綠側是條件的一部分**（`BD-7`）：每一形各附一份**同形而只有一個定義**的
    /// 對照，它必須走得通——否則「回重複碼」可能只是這些 fixture 一律失敗。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0093 §4.14 逐字指名
    fn adr0093_node模式同名兩個回OPERATION_TARGET_AMBIGUOUS() {
        let styles = cell_styles("", "");
        let ce1 = cell_style("CE1", "#eeeeee");
        let ce1_other = cell_style("CE1", "#dddddd");
        let lone = cell(Some("CE1"), "");
        let bare = cell(None, "");

        // 第 1 列：`table:table-cell` 落點，兩定義內容相異。
        let differing = one_row_table(
            &format!("{PARA_P1}{COL_CO1}{ROW_RO1}{ce1}{ce1_other}"),
            &format!("{lone}{bare}"),
        );
        // 第 3 列：兩定義逐屬性相同。
        let identical = one_row_table(
            &format!("{PARA_P1}{COL_CO1}{ROW_RO1}{ce1}{ce1}"),
            &format!("{lone}{bare}"),
        );
        // 第 3 列第二案：三個定義。
        let triple = one_row_table(
            &format!("{PARA_P1}{COL_CO1}{ROW_RO1}{ce1}{ce1_other}{ce1}"),
            &format!("{lone}{bare}"),
        );
        // 第 1 列的 clone 形：兩個使用者 ⇒ v4 走 clone 並成功。
        let cloned = one_row_table(
            &format!("{PARA_P1}{COL_CO1}{ROW_RO1}{ce1}{ce1_other}"),
            &format!("{lone}{lone}"),
        );
        for (label, content) in [
            ("內容相異", &differing),
            ("逐屬性相同", &identical),
            ("三個定義", &triple),
            ("clone 臂", &cloned),
        ] {
            assert_eq!(
                code_on(
                    content,
                    &styles,
                    &set_cell(vec![2, 2, 0], "CE1", CELL_KEY, CELL_VALUE)
                ),
                DUPLICATE_CODE,
                "{label}"
            );
        }

        // 第 2 列：`text:p` 落點，同形。
        let p1 = paragraph_style("P1", "1in");
        let p1_other = paragraph_style("P1", "2in");
        let paragraph_body = r#"<text:p text:style-name="P1">lead</text:p>"#;
        let paragraph_dup = paragraph_content(&format!("{p1}{p1_other}"), paragraph_body);
        assert_eq!(
            code_on(&paragraph_dup, &styles, &paragraph_at(1, "P1", "3in")),
            DUPLICATE_CODE
        );

        // 綠側：同形而只有一個定義者走得通，且確實改到那個定義。
        let single_cell = one_row_table(
            &format!("{PARA_P1}{COL_CO1}{ROW_RO1}{ce1}"),
            &format!("{lone}{bare}"),
        );
        let outcome = run_on(
            &single_cell,
            &styles,
            &set_cell(vec![2, 2, 0], "CE1", CELL_KEY, CELL_VALUE),
        );
        assert_eq!(outcome.report.mode, "in-place");
        assert!(changed_content(&outcome).contains(&cell_style("CE1", CELL_VALUE)));

        let single_paragraph = paragraph_content(&p1, paragraph_body);
        let outcome = run_on(&single_paragraph, &styles, &paragraph_at(1, "P1", "3in"));
        assert_eq!(outcome.report.mode, "in-place");
        assert!(changed_content(&outcome).contains(&paragraph_style("P1", "3in")));
    }

    /// §2.6 第 4 列：`style-name` 模式，`content.xml` `office:automatic-styles`
    /// 同名 2 個 ⇒ fail closed。
    ///
    /// **綠側**：同一形而只有一個定義者仍直接改該定義（v4 行為）。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0093 §4.14 逐字指名
    fn adr0093_style_name模式content同名兩個回OPERATION_TARGET_AMBIGUOUS() {
        let styles = cell_styles("", "");
        let s1 = paragraph_style("S1", "1in");
        let s1_other = paragraph_style("S1", "2in");
        let body = r#"<text:p text:style-name="S1">lead</text:p>"#;
        let operation = StyleOperation::SetStyleProperty {
            style_name: "S1".to_owned(),
            assignment: assignment("style:paragraph-properties/fo:margin-left", "3in"),
        };

        let duplicated = paragraph_content(&format!("{s1}{s1_other}"), body);
        assert_eq!(code_on(&duplicated, &styles, &operation), DUPLICATE_CODE);

        let single = paragraph_content(&s1, body);
        let outcome = run_on(&single, &styles, &operation);
        assert_eq!(outcome.report.changed_part, "content.xml");
        assert!(changed_content(&outcome).contains(&paragraph_style("S1", "3in")));
    }

    /// §2.6 第 5 列：`style-name` 模式，`content.xml` **無**此名而 `styles.xml`
    /// `office:styles` 同名 2 個 ⇒ fail closed。
    ///
    /// 這是**唯一**能證明「第二個容器也被計數」的形（§2.1 第 2 點「兩容器各自
    /// 計數」）：一個只數第一個容器的 selection 查找會在這裡回
    /// `OPERATION_STYLE_NOT_FOUND` 而不是重複碼。故本測試另釘那個對照——
    /// 兩個容器都沒有時才是 `OPERATION_STYLE_NOT_FOUND`。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0093 §4.14 逐字指名
    fn adr0093_style_name模式styles同名兩個回OPERATION_TARGET_AMBIGUOUS() {
        let s1 = paragraph_style("S1", "1in");
        let s1_other = paragraph_style("S1", "2in");
        // content 只有 P1，沒有 S1。
        let content = paragraph_content(&PARA_P1.to_owned(), LEAD);
        let operation = StyleOperation::SetStyleProperty {
            style_name: "S1".to_owned(),
            assignment: assignment("style:paragraph-properties/fo:margin-left", "3in"),
        };

        let duplicated = cell_styles(&format!("{s1}{s1_other}"), "");
        assert_eq!(code_on(&content, &duplicated, &operation), DUPLICATE_CODE);

        // 對照一：第二容器恰一個 ⇒ 受理，且改的是 styles.xml 那一份。
        let single = cell_styles(&s1, "");
        let outcome = run_on(&content, &single, &operation);
        assert_eq!(outcome.report.changed_part, "styles.xml");
        assert!(outcome.content_bytes.is_none());
        let after = String::from_utf8(outcome.styles_bytes.clone().unwrap()).unwrap();
        assert!(after.contains(&paragraph_style("S1", "3in")));

        // 對照二：兩容器皆無 ⇒ 計數 0 的路徑逐字不動（§2.2 第 4 點）。
        assert_eq!(
            code_on(&content, &cell_styles("", ""), &operation),
            "OPERATION_STYLE_NOT_FOUND"
        );
    }

    /// §2.6 第 6 列／§2.3：`create_paragraph_style` 的前置站點是 **existence**
    /// 語意，同名 ≥ 2 仍然是「有」，仍回 `OPERATION_STYLE_ALREADY_EXISTS`。
    ///
    /// 這正是 §2.1 第 1 點把查找拆成兩個符號的理由：誤用 selection 查找會把
    /// 「兩個」判成「沒有」而**建第三個**。本測試的紅案即該誤改——那時本斷言
    /// 會得到 `success`。兩個容器各釘一次。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0093 §4.14 逐字指名
    fn adr0093_同名兩個之create仍回OPERATION_STYLE_ALREADY_EXISTS() {
        let s1 = paragraph_style("S1", "1in");
        let s1_other = paragraph_style("S1", "2in");
        let operation = StyleOperation::CreateParagraphStyle {
            style_name: "S1".to_owned(),
            parent_style_name: None,
            properties: vec![assignment(
                "style:paragraph-properties/fo:margin-left",
                "3in",
            )],
        };

        // (a) 兩個定義都在 content.xml 的 `office:automatic-styles`。
        let in_content = paragraph_content(&format!("{s1}{s1_other}"), LEAD);
        assert_eq!(
            code_on(&in_content, &cell_styles("", ""), &operation),
            "OPERATION_STYLE_ALREADY_EXISTS"
        );
        // (b) 兩個定義都在 styles.xml 的 `office:styles`。
        let bare_content = paragraph_content(&PARA_P1.to_owned(), LEAD);
        assert_eq!(
            code_on(
                &bare_content,
                &cell_styles(&format!("{s1}{s1_other}"), ""),
                &operation
            ),
            "OPERATION_STYLE_ALREADY_EXISTS"
        );

        // 綠側：同一份帶重複定義的來源上，換一個沒被佔用的名字仍建得起來——
        // 拒的是那個名字，不是這份文件。
        let fresh = StyleOperation::CreateParagraphStyle {
            style_name: "Callout".to_owned(),
            parent_style_name: None,
            properties: vec![assignment(
                "style:paragraph-properties/fo:margin-left",
                "3in",
            )],
        };
        let outcome = run_on(&in_content, &cell_styles("", ""), &fresh);
        assert_eq!(outcome.report.mode, "create");
        let after = String::from_utf8(outcome.styles_bytes.clone().unwrap()).unwrap();
        assert!(after.contains(r#"style:name="Callout""#));
    }

    /// §2.6 第 7 列／§2.3：`reanchor_paragraph_style` 只改段落的
    /// `text:style-name`、不改任何定義，故目標名有 2 個定義時仍**受理**
    /// （重錨定前後該段的解析結果集合相同）。
    ///
    /// 兩件事一起釘：受理，且三個定義（來源 P1 與兩個 S1）在輸出裡**逐 byte
    /// 未動**——後者是「不改定義」這句話的可檢查形式。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0093 §4.14 逐字指名
    fn adr0093_同名兩個之reanchor仍受理且定義未動() {
        let p1 = paragraph_style("P1", "1in");
        let s1 = paragraph_style("S1", "2in");
        let s1_other = paragraph_style("S1", "3in");
        let content = paragraph_content(
            &format!("{p1}{s1}{s1_other}"),
            r#"<text:p text:style-name="P1">lead</text:p>"#,
        );

        let outcome = run_on(
            &content,
            &cell_styles("", ""),
            &StyleOperation::ReanchorParagraph {
                paragraph_path: vec![1],
                expected_style_name: "P1".to_owned(),
                style_name: "S1".to_owned(),
            },
        );
        assert_eq!(outcome.report.mode, "reanchor");
        assert!(outcome.styles_bytes.is_none());
        let after = changed_content(&outcome);
        // 三個定義逐 byte 未動。
        assert!(after.contains(&format!("{p1}{s1}{s1_other}")), "定義被改動：{after}");
        // 只有目標段落被重錨定。
        assert_eq!(after.matches(r#"text:style-name="S1""#).count(), 1);
        assert_eq!(after.matches(r#"text:style-name="P1""#).count(), 0);
    }

    /// §2.6 第 8、9 列：同名跨 **family**、同名跨 **part** 皆**不**構成重複，
    /// 行為與 v4 逐 byte 相同。
    ///
    /// 第 8 列（跨 family）沿用 `同名不同family的樣式不串名` 的形；本測試在
    /// v5 下重釘它，因為 `resolve` 若漏掉 `style:family` 這一個合取項，那個
    /// fixture 會由「兩個 family 各一個」被誤算成「同名兩個」。
    ///
    /// 第 9 列（跨 part）：`content.xml` 自動樣式一個、`styles.xml` 共用樣式
    /// 一個，`style-name` 模式取 content 者——跨容器優先序維持今日
    /// （§2.1 第 2 點），`styles.xml` 逐 byte 未動。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0093 §4.14 逐字指名
    fn adr0093_唯一解析之輸入行為與v4逐byte相同() {
        // 第 8 列：`paragraph` S1 與 `table-cell` S1 各一。
        let paragraph_s1 = paragraph_style("S1", "1in");
        let cell_s1 = cell_style("S1", "#eeeeee");
        let cross_family = cell_content(
            &format!("{paragraph_s1}{COL_CO1}{ROW_RO1}{cell_s1}"),
            &format!(
                r#"<text:p text:style-name="S1">lead</text:p>{}"#,
                table(
                    &format!("{COLUMN}{COLUMN}"),
                    &row(&format!("{}{}", cell(Some("S1"), ""), cell(None, "")))
                )
            ),
        );
        let styles = cell_styles("", "");
        let from_cell = changed_content(&run_on(
            &cross_family,
            &styles,
            &set_cell(vec![2, 2, 0], "S1", CELL_KEY, CELL_VALUE),
        ));
        assert!(from_cell.contains(&paragraph_s1), "paragraph S1 被改動");
        assert!(from_cell.contains(&cell_style("S1", CELL_VALUE)));
        let from_paragraph = changed_content(&run_on(
            &cross_family,
            &styles,
            &paragraph_at(1, "S1", "2in"),
        ));
        assert!(from_paragraph.contains(&cell_s1), "table-cell S1 被改動");
        assert!(from_paragraph.contains(&paragraph_style("S1", "2in")));

        // 第 9 列：同名同 family 跨 part，`style-name` 模式。
        let auto_s1 = paragraph_style("S1", "1in");
        let common_s1 = paragraph_style("S1", "4in");
        let cross_part = paragraph_content(&auto_s1, LEAD);
        let outcome = run_on(
            &cross_part,
            &cell_styles(&common_s1, ""),
            &StyleOperation::SetStyleProperty {
                style_name: "S1".to_owned(),
                assignment: assignment("style:paragraph-properties/fo:margin-left", "3in"),
            },
        );
        assert_eq!(outcome.report.changed_part, "content.xml");
        // styles.xml 未宣告重寫 ⇒ 那一份定義逐 byte 未動。
        assert!(outcome.styles_bytes.is_none());
        let after = changed_content(&outcome);
        assert!(after.contains(&paragraph_style("S1", "3in")));
    }

    // --- ADR-0094 §2.8：`graphic` 之合成 fixture（配方即下面這幾個建構函式）----
    //
    // 與 ADR-0092／0093 那兩批同形：**操作 fixture 不是投影 fixture**，不經
    // `tools/build_projection_fixtures.py` 產生，亦不動任何 `*-lock.json` 的
    // `sets`（§2.8）。**全部合成**——fail-closed 見證不得取自真實文件。
    //
    // `xmlns:draw` 的值以 `{DRAW_NAMESPACE}` 內插，不再寫一次 URN 字面
    // （§3.1：`draw` 之值不得新增第三個字串字面）。
    //
    // 位址以 `office:text` 的**元素子節點**索引計：第 0 個固定是
    // `text:sequence-decls`，第 1 個是本文段落（`P1`）；`draw:frame` 等載體掛在
    // 該段落之下（真實文件即如此，§1.2：content.xml 的 frame 全在第一個
    // `office:text` 內），故最短的 frame 位址是 `1/0`。

    fn graphic_content(automatic: &str, body: &str) -> String {
        format!(
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8"?>"#,
                r#"<office:document-content"#,
                r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
                r#" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0""#,
                r#" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0""#,
                r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
                r#" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0""#,
                r#" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0""#,
                r#" xmlns:draw="{}""#,
                r#" office:version="1.4">"#,
                r#"<office:automatic-styles>{}</office:automatic-styles>"#,
                r#"<office:body><office:text><text:sequence-decls/>{}"#,
                r#"</office:text></office:body></office:document-content>"#,
            ),
            DRAW_NAMESPACE, automatic, body
        )
    }

    /// styles.xml。`graphic` 的 common style 需要 `draw`／`svg` 兩個命名空間，
    /// 故不沿用 `cell_styles()`。
    fn graphic_styles(common: &str, automatic: &str) -> String {
        format!(
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8"?>"#,
                r#"<office:document-styles"#,
                r#" xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0""#,
                r#" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0""#,
                r#" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0""#,
                r#" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0""#,
                r#" xmlns:draw="{}""#,
                r#" office:version="1.4">"#,
                r#"<office:styles>{}</office:styles>"#,
                r#"<office:automatic-styles>{}</office:automatic-styles>"#,
                r#"</office:document-styles>"#,
            ),
            DRAW_NAMESPACE, common, automatic
        )
    }

    /// `style:family="graphic"` 的樣式定義；`fill` 是 `draw:fill` 的值，與指派
    /// 用的鍵（`style:wrap`）不同，故「原定義逐 byte 未改」的比對不會被值域巧合
    /// 掩蓋。
    fn graphic_style(name: &str, fill: &str) -> String {
        format!(
            concat!(
                r#"<style:style style:name="{}" style:family="graphic">"#,
                r#"<style:graphic-properties draw:fill="{}"/></style:style>"#,
            ),
            name, fill
        )
    }

    /// `draw:frame`。`extra` 為額外屬性、`inner` 為子元素。
    fn frame(style_name: Option<&str>, extra: &str, inner: &str) -> String {
        let anchor = style_name.map_or_else(String::new, |name| {
            format!(r#" draw:style-name="{name}""#)
        });
        format!(
            concat!(
                r#"<draw:frame{}{} text:anchor-type="paragraph""#,
                r#" svg:width="2cm" svg:height="1cm">{}</draw:frame>"#,
            ),
            anchor, extra, inner
        )
    }

    /// `draw:text-box`，內含一個段落（frame 的 75% 是文字方塊，§1.2）。
    fn text_box(inner: &str) -> String {
        format!(r#"<draw:text-box>{inner}</draw:text-box>"#)
    }

    /// `draw:image`；`xlink:href` 指向不存在的圖檔會使 fixture 見證到
    /// `ODF_PACKAGE_REFERENCE_MISSING` 而非落點圍欄，故內嵌 binary-data。
    const IMAGE: &str = concat!(
        r#"<draw:image draw:mime-type="image/png">"#,
        r#"<office:binary-data>iVBORw0KGgo=</office:binary-data></draw:image>"#,
    );

    /// 文字方塊內的段落**不掛** `text:style-name`：掛上去會讓同一份 fixture 的
    /// paragraph 落點多一個使用者，把 in-place 的對照變成 clone。
    const BOX_TEXT: &str = r#"<text:p>t</text:p>"#;

    /// `graphic` 樣式的另一種載體（§1.2 末列六種之一）；**不**受理為落點，
    /// 但**是**使用者母體的成員。
    fn custom_shape(style_name: &str) -> String {
        format!(
            concat!(
                r#"<draw:custom-shape draw:style-name="{}" text:anchor-type="paragraph">"#,
                r#"<text:p>s</text:p></draw:custom-shape>"#,
            ),
            style_name
        )
    }

    /// 本文段落；載體掛在它下面，故位址自 `1/0` 起。
    fn lead_with(inner: &str) -> String {
        format!(r#"<text:p text:style-name="P1">lead{inner}</text:p>"#)
    }

    fn set_frame(path: Vec<usize>, expected: &str, key: &str, value: &str) -> StyleOperation {
        StyleOperation::SetNodeProperty {
            paragraph_path: path,
            expected_style_name: expected.to_owned(),
            assignment: assignment(key, value),
        }
    }

    /// 指派固定用 `style:wrap`——§6.1 的頭條能力（「這張圖的環繞方式」）就在
    /// 這個鍵上，而它是 **`style:` 前綴**：一份把 `graphic` 白名單寫成
    /// `{fo, draw, svg}` 的落地會拒絕它，卻能讓其餘條件全綠（工單池 `T-0094-2`）。
    const GRAPHIC_KEY: &str = "style:graphic-properties/style:wrap";
    const GRAPHIC_VALUE: &str = "parallel";

    /// 導航到某位址並回傳該節點——用於「先確認落點確實是所宣稱的元素」，
    /// 否則 `Err` 可能只是索引越界。
    fn node_at(part: &ParsedPart, text_root: Node, path: &[usize]) -> Node {
        let mut current = text_root;
        for index in path {
            current = element_children(&part.xot, current)[*index];
        }
        current
    }

    fn parsed(content: &str) -> (ParsedPart, Node) {
        let part = parse_part(content.as_bytes(), &control()).expect("content 可解析");
        let text_root = find_descendant(&part.xot, part.document, OFFICE_NAMESPACE, "text")
            .expect("office:text 存在");
        (part, text_root)
    }

    /// §2.6 第 2、9 列與 §2.2：family 由**落點元素**推導——`draw:frame` 為
    /// `graphic`，其載體是 `draw:style-name`；同一份 fixture 上的 `text:p`
    /// 仍推導為 `paragraph`。
    ///
    /// 第 9 列：單一使用者 ⇒ in-place，且**不產生新樣式**。
    /// 第 2 列：frame 無 `draw:style-name`、或 `expected_style_name` 不等，
    /// 皆 `OPERATION_STYLE_PRECONDITION_MISMATCH`——**不新增「為裸 frame 建樣式」
    /// 的路徑**。
    ///
    /// 紅案：把 `landing_family()` 的 `draw:frame` 臂改回 `None`，本測試第一組
    /// 斷言即由 `Some(Graphic)` 變 `None`、整條操作由 in-place 變
    /// `OPERATION_STYLE_TARGET_INVALID`。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0094 §4.14 逐字指名
    fn adr0094_frame落點之graphic_family由落點推導() {
        let automatic = format!(
            "{PARA_P1}{}{}",
            graphic_style("GR1", "solid"),
            graphic_style("GR2", "none")
        );
        let body = lead_with(&format!(
            "{}{}{}",
            frame(Some("GR1"), "", &text_box(BOX_TEXT)),
            frame(Some("GR2"), "", &text_box(BOX_TEXT)),
            frame(None, "", &text_box(BOX_TEXT)),
        ));
        let content = graphic_content(&automatic, &body);
        let styles = graphic_styles("", "");

        let (part, text_root) = parsed(&content);
        // 落點確實是 `draw:frame`，且 family 推導為 `graphic`。
        for index in 0..3 {
            let node = node_at(&part, text_root, &[1, index]);
            assert!(is_element(&part.xot, node, DRAW_NAMESPACE, "frame"), "{index}");
            assert_eq!(
                landing_family(&part.xot, node),
                Some(StyleFamily::Graphic),
                "{index}"
            );
        }
        // 對照：同一份 fixture 上的 `text:p` 仍是 `paragraph`。
        assert_eq!(
            landing_family(&part.xot, node_at(&part, text_root, &[1])),
            Some(StyleFamily::Paragraph)
        );

        // 第 9 列：單一使用者 ⇒ in-place、無新樣式。
        let outcome = run_on(
            &content,
            &styles,
            &set_frame(vec![1, 0], "GR1", GRAPHIC_KEY, GRAPHIC_VALUE),
        );
        assert_eq!(outcome.report.mode, "in-place");
        assert!(outcome.report.cow_style_name.is_none());
        assert!(outcome.styles_bytes.is_none());
        assert_eq!(outcome.report.changed_part, "content.xml");
        assert_eq!(outcome.report.matched_target, "paragraph-path:1/0");
        let after = changed_content(&outcome);
        assert!(!after.contains("P7OP"), "in-place 卻產生了新樣式：{after}");
        // 載體是 `draw:style-name`：改到的是 GR1 的定義，GR2 逐 byte 未動。
        assert!(after.contains(concat!(
            r#"<style:style style:name="GR1" style:family="graphic">"#,
            r#"<style:graphic-properties draw:fill="solid" style:wrap="parallel"/>"#,
            r#"</style:style>"#,
        )));
        assert!(after.contains(&graphic_style("GR2", "none")));

        // 第 2 列 (a)：frame 無 `draw:style-name`。
        assert_eq!(
            code_on(
                &content,
                &styles,
                &set_frame(vec![1, 2], "GR1", GRAPHIC_KEY, GRAPHIC_VALUE)
            ),
            "OPERATION_STYLE_PRECONDITION_MISMATCH"
        );
        // 第 2 列 (b)：`expected_style_name` 不等。
        assert_eq!(
            code_on(
                &content,
                &styles,
                &set_frame(vec![1, 1], "不是這個", GRAPHIC_KEY, GRAPHIC_VALUE)
            ),
            "OPERATION_STYLE_PRECONDITION_MISMATCH"
        );
        // 綠側：同一份 fixture 上名字對得上的那個 frame 走得通。
        assert_eq!(
            run_on(
                &content,
                &styles,
                &set_frame(vec![1, 1], "GR2", GRAPHIC_KEY, GRAPHIC_VALUE)
            )
            .report
            .mode,
            "in-place"
        );
    }

    /// §2.3／§2.6 第 7、8 列之臂／§2.8 主案：兩個 frame 共用一個 content 自動
    /// 樣式時**必走 clone**，原定義**逐 byte 未改**，且只有目標 frame 重錨定。
    ///
    /// 紅案：把 clone 臂的條件改回 `matches!(family, StyleFamily::TableCell)`，
    /// `graphic` 即落到 paragraph 的 `else` 臂（空殼＋parent 連結），
    /// 「新樣式逐字為深複製」與「不帶 parent 連結」兩個斷言同時轉紅。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0094 §4.14 逐字指名
    fn adr0094_共用graphic樣式走clone且原定義逐byte不變() {
        let definition = graphic_style("GR1", "solid");
        let automatic = format!("{PARA_P1}{definition}");
        let body = lead_with(&format!(
            "{}{}",
            frame(Some("GR1"), "", &text_box(BOX_TEXT)),
            frame(Some("GR1"), "", &text_box(BOX_TEXT)),
        ));
        let content = graphic_content(&automatic, &body);
        let styles = graphic_styles("", "");

        let outcome = run_on(
            &content,
            &styles,
            &set_frame(vec![1, 0], "GR1", GRAPHIC_KEY, GRAPHIC_VALUE),
        );
        assert_eq!(outcome.report.mode, "copy-on-write");
        assert_eq!(outcome.report.cow_style_name.as_deref(), Some("P7OP1"));
        assert!(outcome.styles_bytes.is_none());
        assert_eq!(outcome.report.changed_part, "content.xml");

        let after = changed_content(&outcome);
        // 原定義逐 byte 未改：輸入寫下的那段字面仍原樣出現在輸出裡。
        assert!(after.contains(&definition), "原 GR1 定義被改動：{after}");
        // 新樣式：graphic family、深複製原屬性與子元素、加上指派。
        assert!(after.contains(concat!(
            r#"<style:style style:name="P7OP1" style:family="graphic">"#,
            r#"<style:graphic-properties draw:fill="solid" style:wrap="parallel"/>"#,
            r#"</style:style>"#,
        )));
        // **不**新增指向原自動樣式的 parent 連結。
        assert!(!after.contains("style:parent-style-name"));
        // 只有目標 frame 重錨定。
        assert_eq!(after.matches(r#"draw:style-name="P7OP1""#).count(), 1);
        assert_eq!(after.matches(r#"draw:style-name="GR1""#).count(), 1);
    }

    /// §2.6 第 10 列／§2.8 第一個追加案：原樣式帶
    /// `style:parent-style-name="Graphics"`（common style 在 styles.xml，帶自己的
    /// `style:graphic-properties`）與 `style:paragraph-properties`、
    /// `style:text-properties` 子元素，被兩個 frame 共用。
    ///
    /// clone **逐項保留**：全部屬性（含 parent 連結）與全部子元素。目標 frame 的
    /// computed style（**含經 parent 鏈自 styles.xml 解析所得者**）＝前 ⊕ 指派，
    /// 其可檢查形式是：parent 連結仍指向 `Graphics`、`Graphics` 所在的 styles.xml
    /// **未宣告重寫**故逐 byte 保留、另一個 frame 仍錨在原樣式上。
    ///
    /// `style:text-properties` 子元素在本母體 0 例（§2.7 `R-7`），故此處為
    /// **fixture 見證**。
    ///
    /// 紅案：clone 後把 `style:parent-style-name` 刪掉（或改成指向 `GR1`），
    /// 兩個 `matches().count()` 斷言分別轉紅。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0094 §4.14 逐字指名
    fn adr0094_clone保留原parent_style_name且不新增parent() {
        let definition = concat!(
            r#"<style:style style:name="GR1" style:family="graphic""#,
            r#" style:parent-style-name="Graphics">"#,
            r#"<style:graphic-properties draw:fill="solid"/>"#,
            r#"<style:paragraph-properties fo:text-align="end"/>"#,
            r#"<style:text-properties fo:font-weight="bold"/></style:style>"#,
        );
        let common = concat!(
            r#"<style:style style:name="Graphics" style:family="graphic">"#,
            r#"<style:graphic-properties fo:margin-left="1cm"/></style:style>"#,
        );
        let automatic = format!("{PARA_P1}{definition}");
        let body = lead_with(&format!(
            "{}{}",
            frame(Some("GR1"), "", &text_box(BOX_TEXT)),
            frame(Some("GR1"), "", &text_box(BOX_TEXT)),
        ));
        let content = graphic_content(&automatic, &body);
        let styles = graphic_styles(common, "");

        let outcome = run_on(
            &content,
            &styles,
            &set_frame(vec![1, 0], "GR1", GRAPHIC_KEY, GRAPHIC_VALUE),
        );
        assert_eq!(outcome.report.mode, "copy-on-write");
        // styles.xml 未宣告重寫 ⇒ `Graphics` 的定義逐 byte 保留，parent 鏈完整。
        assert!(outcome.styles_bytes.is_none());

        let after = changed_content(&outcome);
        assert!(after.contains(definition), "原 GR1 定義被改動：{after}");
        // 逐項保留：parent 連結與三個子元素全在，指派落在 graphic-properties 上。
        assert!(after.contains(concat!(
            r#"<style:style style:name="P7OP1" style:family="graphic""#,
            r#" style:parent-style-name="Graphics">"#,
            r#"<style:graphic-properties draw:fill="solid" style:wrap="parallel"/>"#,
            r#"<style:paragraph-properties fo:text-align="end"/>"#,
            r#"<style:text-properties fo:font-weight="bold"/></style:style>"#,
        )));
        // 原樣式與 clone 各帶一個指向 `Graphics` 的 parent 連結；
        // **沒有**任何指向原自動樣式 `GR1` 的 parent 連結被新增。
        assert_eq!(
            after.matches(r#"style:parent-style-name="Graphics""#).count(),
            2
        );
        assert_eq!(
            after.matches(r#"style:parent-style-name="GR1""#).count(),
            0
        );
        // 另一個 frame 仍錨在 GR1 上 ⇒ 其 computed style 零變化。
        assert_eq!(after.matches(r#"draw:style-name="GR1""#).count(), 1);
        assert_eq!(after.matches(r#"draw:style-name="P7OP1""#).count(), 1);
    }

    /// §2.4 第 1、2 點／§2.6 第 4 列：`graphic` 落點的鍵白名單——三個元素段，
    /// 前綴依元素段而異。
    ///
    /// **綠側逐前綴普查**：`style:graphic-properties` 下的四個前綴
    /// （`fo`／`style`／`draw`／`svg`）**各一案**，`style:` 那一案即
    /// 工單池 `T-0094-2` 所指之處——§1.2 第 13 項的八個環繞／錨定屬性全是
    /// `style:` 前綴，一份漏掉它的白名單會讓 §6.1 的頭條能力整個做不到而其餘
    /// 條件全綠。
    ///
    /// 紅案：自 `style:graphic-properties` 的前綴集刪掉 `"style"`，
    /// `style:wrap`／`style:number-wrapped-paragraphs` 兩案由 in-place 轉
    /// `OPERATION_STYLE_KEY_UNSUPPORTED`；把 `_ => false` 改成 `_ => true`，
    /// `style:table-cell-properties/fo:border` 一案由拒轉受理。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0094 §4.14 逐字指名
    fn adr0094_graphic鍵白名單三元素段與四前綴() {
        let automatic = format!("{PARA_P1}{}", graphic_style("GR1", "solid"));
        let body = lead_with(&frame(Some("GR1"), "", &text_box(BOX_TEXT)));
        let content = graphic_content(&automatic, &body);
        let styles = graphic_styles("", "");

        for key in [
            // §2.6 第 4 列逐字四案。
            "style:graphic-properties/text:anchor-type",
            "style:graphic-properties/loext:allow-overlap",
            "style:paragraph-properties/draw:fill",
            "style:table-cell-properties/fo:border",
            // 元素段不在三者內；前綴在 paragraph-／text-properties 下不受理。
            "style:table-column-properties/style:column-width",
            "style:graphic-properties/table:align",
            "style:text-properties/svg:stroke-color",
            "style:paragraph-properties/svg:stroke-color",
            "style:text-properties/draw:fill",
        ] {
            assert_eq!(
                code_on(
                    &content,
                    &styles,
                    &set_frame(vec![1, 0], "GR1", key, "true")
                ),
                "OPERATION_STYLE_KEY_UNSUPPORTED",
                "{key}"
            );
        }

        for (key, value) in [
            // `style:graphic-properties` × 四個前綴，`style:` 在內。
            ("style:graphic-properties/fo:margin-left", "1cm"),
            ("style:graphic-properties/style:wrap", "parallel"),
            ("style:graphic-properties/style:number-wrapped-paragraphs", "2"),
            ("style:graphic-properties/draw:fill", "bitmap"),
            ("style:graphic-properties/svg:stroke-width", "0.05cm"),
            // `style:paragraph-properties`／`style:text-properties` × {fo, style}。
            ("style:paragraph-properties/fo:text-align", "end"),
            ("style:paragraph-properties/style:writing-mode", "lr-tb"),
            ("style:text-properties/fo:font-weight", "bold"),
            ("style:text-properties/style:text-underline-style", "solid"),
        ] {
            assert_eq!(
                run_on(
                    &content,
                    &styles,
                    &set_frame(vec![1, 0], "GR1", key, value)
                )
                .report
                .mode,
                "in-place",
                "{key}"
            );
        }
    }

    /// §2.4 第 4 點／§2.6 第 5 列：把 `draw` 釘進 `parse_property_key()` 的前綴
    /// 表**未擴**另兩個 family 的受理面。
    ///
    /// 這是 `M-c` 兩個站點的補償關係之見證：只做前綴表而不做
    /// `check_key_family()` 的 paragraph 白名單，本測試前兩組斷言即轉紅。
    ///
    /// 綠側**逐前綴普查**：paragraph 落點今日的四個前綴 `{fo, style, svg, text}`
    /// 各一案。`style:paragraph-properties/style:writing-mode` 是 `R-5` 排除集
    /// 首列之真鍵（10／10 控制文件皆有），一份把 paragraph 白名單寫成
    /// `{fo, svg, text}` 的落地會靜默拒絕它（工單池 `T-0094-2` 之對稱案）。
    ///
    /// 紅案：把 `Paragraph` 臂的前綴判斷改成 `true`（等同不立白名單），
    /// 第一組的 `draw:` 兩案由拒轉受理。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0094 §4.14 逐字指名
    fn adr0094_draw前綴未擴paragraph與table_cell之受理() {
        // paragraph 落點：位址 1 是 `text:p`，其 `P1` 為單一使用者的自動樣式。
        let automatic = format!("{PARA_P1}{}", graphic_style("GR1", "solid"));
        let body = lead_with(&frame(Some("GR1"), "", &text_box(BOX_TEXT)));
        let paragraph_landing = graphic_content(&automatic, &body);
        let paragraph_styles = graphic_styles("", "");
        let at_paragraph = |key: &str, value: &str| StyleOperation::SetNodeProperty {
            paragraph_path: vec![1],
            expected_style_name: "P1".to_owned(),
            assignment: assignment(key, value),
        };
        for key in [
            "style:paragraph-properties/draw:fill",
            "style:graphic-properties/draw:fill",
            "style:text-properties/draw:fill",
        ] {
            assert_eq!(
                code_on(
                    &paragraph_landing,
                    &paragraph_styles,
                    &at_paragraph(key, "solid")
                ),
                "OPERATION_STYLE_KEY_UNSUPPORTED",
                "{key}"
            );
        }
        // 綠側：paragraph 落點今日的四個前綴逐一仍受理（受理面與 v5 相同）。
        for (key, value) in [
            ("style:paragraph-properties/fo:text-align", "end"),
            ("style:paragraph-properties/style:writing-mode", "lr-tb"),
            ("style:text-properties/svg:stroke-color", "red"),
            ("style:text-properties/text:display", "true"),
            ("style:graphic-properties/fo:background-color", "yellow"),
        ] {
            assert_eq!(
                run_on(
                    &paragraph_landing,
                    &paragraph_styles,
                    &at_paragraph(key, value)
                )
                .report
                .mode,
                "in-place",
                "{key}"
            );
        }

        // `table-cell` 落點：白名單不動，`draw:` 仍不受理。
        let cell_automatic =
            format!("{PARA_P1}{COL_CO1}{ROW_RO1}{}", cell_style("CE1", "#eeeeee"));
        let cell_landing = one_row_table(
            &cell_automatic,
            &format!("{}{}", cell(Some("CE1"), ""), cell(None, "")),
        );
        let cell_styles_xml = cell_styles("", "");
        for key in [
            "style:table-cell-properties/draw:fill",
            "style:paragraph-properties/draw:fill",
            "style:graphic-properties/draw:fill",
        ] {
            assert_eq!(
                code_on(
                    &cell_landing,
                    &cell_styles_xml,
                    &set_cell(vec![2, 2, 0], "CE1", key, "solid")
                ),
                "OPERATION_STYLE_KEY_UNSUPPORTED",
                "{key}"
            );
        }
        // 綠側：`table-cell` 的兩個前綴仍受理。
        for (key, value) in [
            ("style:table-cell-properties/fo:background-color", "yellow"),
            ("style:table-cell-properties/style:vertical-align", "top"),
        ] {
            assert_eq!(
                run_on(
                    &cell_landing,
                    &cell_styles_xml,
                    &set_cell(vec![2, 2, 0], "CE1", key, value)
                )
                .report
                .mode,
                "in-place",
                "{key}"
            );
        }
    }

    /// §2.1 第 2 點／§2.6 第 1 列：`draw:frame` **以外**的 `draw:style-name`
    /// 載體與 frame 的子元素不受理為落點。
    ///
    /// 逐字四案：`draw:custom-shape`（真實載體，母體 2,339 個）、
    /// `draw:text-box`、`draw:image`（frame 的子元素）、`table:table`。
    ///
    /// **綠側是條件的一部分**（`BD-7`）：同一份 fixture 上的 frame 必須被受理，
    /// 否則「回圍欄碼」可能只是導航對這份文件一律失敗。
    ///
    /// 紅案：把 `draw:custom-shape`（或另三個之一）加進 `landing_family()`，
    /// 該案的兩個斷言（導航器與整條操作）同時轉紅。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0094 §4.14 逐字指名
    fn adr0094_frame以外之draw_style_name載體不受理為落點() {
        let automatic = format!(
            "{PARA_P1}{COL_CO1}{ROW_RO1}{}{}",
            graphic_style("GR1", "solid"),
            graphic_style("GR2", "none")
        );
        let body = format!(
            "{}{}",
            lead_with(&format!(
                "{}{}{}",
                frame(Some("GR1"), "", &text_box(BOX_TEXT)),
                frame(Some("GR2"), "", IMAGE),
                custom_shape("GR1"),
            )),
            table(
                &format!("{COLUMN}{COLUMN}"),
                &row(&format!("{}{}", cell(None, ""), cell(None, "")))
            ),
        );
        let content = graphic_content(&automatic, &body);
        let styles = graphic_styles("", "");

        let (part, text_root) = parsed(&content);
        // 先確認每個落點確實是所宣稱的元素。
        for (label, path, namespace, local) in [
            ("draw:custom-shape", vec![1usize, 2], DRAW_NAMESPACE, "custom-shape"),
            ("draw:text-box", vec![1usize, 0, 0], DRAW_NAMESPACE, "text-box"),
            ("draw:image", vec![1usize, 1, 0], DRAW_NAMESPACE, "image"),
        ] {
            let node = node_at(&part, text_root, &path);
            assert!(is_element(&part.xot, node, namespace, local), "{label}");
            assert_eq!(landing_family(&part.xot, node), None, "{label}");
            let error = navigate_paragraph(&part.xot, text_root, &path)
                .expect_err(&format!("{label} 落點必須被拒"));
            assert_eq!(
                error.diagnostic().code,
                "OPERATION_STYLE_TARGET_INVALID",
                "{label}"
            );
            // 整條操作也必須回同一個碼，而不是在更後面的某處失敗。
            assert_eq!(
                code_on(
                    &content,
                    &styles,
                    &set_frame(path, "GR1", GRAPHIC_KEY, GRAPHIC_VALUE)
                ),
                "OPERATION_STYLE_TARGET_INVALID",
                "{label}"
            );
        }

        // 綠側：同一份 fixture 上的兩個 frame 被受理。
        for (path, name) in [(vec![1usize, 0], "GR1"), (vec![1usize, 1], "GR2")] {
            let node = node_at(&part, text_root, &path);
            assert!(is_element(&part.xot, node, DRAW_NAMESPACE, "frame"));
            assert_eq!(
                landing_family(&part.xot, node),
                Some(StyleFamily::Graphic),
                "{name}"
            );
        }
        // GR2 只有一個使用者 ⇒ in-place；GR1 被 frame 與 custom-shape 共用 ⇒ clone。
        assert_eq!(
            run_on(
                &content,
                &styles,
                &set_frame(vec![1, 1], "GR2", GRAPHIC_KEY, GRAPHIC_VALUE)
            )
            .report
            .mode,
            "in-place"
        );
    }

    /// §2.2 表末列／§2.6 第 7、8 列：使用者母體對**元素名封閉**。
    ///
    /// 四類消費者各自都能把臂從 in-place 推成 clone，每一類都附**同形而少掉該
    /// 消費者**的對照 fixture，該對照必須走 in-place——漏計哪一類，哪一組斷言
    /// 就轉紅：
    ///
    /// * (a) `draw:custom-shape`（§1.2 末列六種真實載體之一，第 7 列）；
    /// * (b) content 自動樣式以其為 parent（繼承消費者，第 8 列）；
    /// * (c) 本 repo **從未列舉**的載體（此處用 `draw:ellipse`）——這一項才是
    ///   「對元素名封閉」的見證：以元素名列舉的實作在此轉紅；
    /// * (d) 反向：`draw:text-style-name` 同值**不計**（§2.2：它指向 paragraph
    ///   樣式、投影分類 `KnownUnread`、不標 family），故該 fixture 仍走 in-place。
    ///
    /// 紅案：把載體判斷限縮成 `is_element(xot, node, DRAW_NAMESPACE, "frame")`，
    /// (a)、(c) 由 clone 轉 in-place；刪掉 `inheritors`，(b) 轉 in-place；
    /// 把引用屬性的比對改成後綴／包含比對，(d) 由 in-place 轉 clone。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0094 §4.14 逐字指名
    fn adr0094_frame使用者母體對元素名封閉() {
        let definition = graphic_style("GR1", "solid");
        let base = format!("{PARA_P1}{definition}");
        let styles = graphic_styles("", "");
        let lone = frame(Some("GR1"), "", &text_box(BOX_TEXT));

        // 對照：只有一個 frame 用 GR1。
        let alone = graphic_content(&base, &lead_with(&lone));
        // (a) `draw:custom-shape` 同名。
        let with_shape =
            graphic_content(&base, &lead_with(&format!("{lone}{}", custom_shape("GR1"))));
        // (b) 繼承消費者。
        let inheritor = concat!(
            r#"<style:style style:name="GR2" style:family="graphic""#,
            r#" style:parent-style-name="GR1">"#,
            r#"<style:graphic-properties draw:fill="none"/></style:style>"#,
        );
        let with_inheritor =
            graphic_content(&format!("{base}{inheritor}"), &lead_with(&lone));
        // (c) 未列舉的載體。
        let ellipse = concat!(
            r#"<draw:ellipse draw:style-name="GR1" text:anchor-type="paragraph">"#,
            r#"<text:p>e</text:p></draw:ellipse>"#,
        );
        let with_ellipse = graphic_content(&base, &lead_with(&format!("{lone}{ellipse}")));
        // (d) `draw:text-style-name` 同值——**不是** graphic 樣式的引用。
        let text_style_carrier = graphic_content(
            &base,
            &lead_with(&format!(
                "{lone}{}",
                frame(None, r#" draw:text-style-name="GR1""#, &text_box(BOX_TEXT))
            )),
        );

        // 末欄是重錨定後仍指向 `GR1` 的 `draw:style-name` 個數：(a)／(c) 的另一個
        // 載體不動，(b) 的消費者是樣式而非載體故為 0。
        for (label, content, expected, remaining) in [
            ("對照：單一 frame", &alone, "in-place", 1usize),
            ("(a) draw:custom-shape", &with_shape, "copy-on-write", 1),
            ("(b) 繼承消費者", &with_inheritor, "copy-on-write", 0),
            ("(c) 未列舉載體 draw:ellipse", &with_ellipse, "copy-on-write", 1),
            ("(d) draw:text-style-name 不計", &text_style_carrier, "in-place", 1),
        ] {
            let outcome = run_on(
                content,
                &styles,
                &set_frame(vec![1, 0], "GR1", GRAPHIC_KEY, GRAPHIC_VALUE),
            );
            assert_eq!(outcome.report.mode, expected, "{label}");
            let after = changed_content(&outcome);
            assert_eq!(
                after.matches(r#"draw:style-name="GR1""#).count(),
                remaining,
                "{label}"
            );
            if expected == "copy-on-write" {
                // 走 clone 時原定義逐 byte 未改，只有目標 frame 重錨定。
                assert!(after.contains(&definition), "{label}");
                assert_eq!(
                    after.matches(r#"draw:style-name="P7OP1""#).count(),
                    1,
                    "{label}"
                );
            } else {
                assert!(!after.contains("P7OP"), "{label}");
            }
        }
    }

    /// §2.1 第 1 點／§2.6 第 13 列：paragraph 與 `table-cell` 落點的輸出與
    /// **v5 逐 byte 相同**。
    ///
    /// 下面五個字面是在釘選 revision（`ADR-0094` 落地前的 v5 樹）上以同樣的
    /// 輸入實跑而得，逐字抄入；本測試把它們與落地後的輸出逐 byte 比對。既有的
    /// 「必跑，不改」測試釘的是**性質**，本測試釘的是**bytes**。
    ///
    /// 五案：paragraph node 模式之 in-place、paragraph node 模式之 CoW
    /// （凍結的 `else` 臂）、paragraph `style-name` 模式、`table-cell` 之 clone、
    /// `table-cell` 之 in-place。
    ///
    /// 紅案：任何一處改到 paragraph 的 `else` 臂、`table-cell` 的 clone 臂、
    /// 或 `parse_property_key()` 對既有四個前綴的對映，本測試即逐 byte 轉紅。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0094 §4.14 逐字指名
    fn adr0094_paragraph與table_cell落點之輸出與v5逐byte相同() {
        const V5_PARAGRAPH_IN_PLACE: &str = r##"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" office:version="1.4"><office:automatic-styles><style:style style:name="P1" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:text-align="end"/></style:style></office:automatic-styles><office:body><office:text><text:h text:style-name="Heading_20_1" text:outline-level="1">標題</text:h><text:p text:style-name="P1">自動樣式段</text:p><text:p text:style-name="Standard">共用一</text:p><text:p text:style-name="Standard">共用二</text:p></office:text></office:body></office:document-content>"##;
        const V5_PARAGRAPH_COPY_ON_WRITE: &str = r##"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" office:version="1.4"><office:automatic-styles><style:style style:name="P1" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:text-align="center"/></style:style><style:style style:name="P7OP1" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:text-align="end"/></style:style></office:automatic-styles><office:body><office:text><text:h text:style-name="Heading_20_1" text:outline-level="1">標題</text:h><text:p text:style-name="P1">自動樣式段</text:p><text:p text:style-name="P7OP1">共用一</text:p><text:p text:style-name="Standard">共用二</text:p></office:text></office:body></office:document-content>"##;
        const V5_PARAGRAPH_STYLE_MODE: &str = r##"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" office:version="1.4"><office:automatic-styles><style:style style:name="P1" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:text-align="end"/></style:style></office:automatic-styles><office:body><office:text><text:h text:style-name="Heading_20_1" text:outline-level="1">標題</text:h><text:p text:style-name="P1">自動樣式段</text:p><text:p text:style-name="Standard">共用一</text:p><text:p text:style-name="Standard">共用二</text:p></office:text></office:body></office:document-content>"##;
        const V5_CELL_CLONE: &str = r##"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:number="urn:oasis:names:tc:opendocument:xmlns:datastyle:1.0" office:version="1.4"><office:automatic-styles><style:style style:name="P1" style:family="paragraph"><style:paragraph-properties fo:margin-left="1in"/></style:style><style:style style:name="CO1" style:family="table-column"><style:table-column-properties style:column-width="2in"/></style:style><style:style style:name="RO1" style:family="table-row"><style:table-row-properties style:row-height="0.5in"/></style:style><style:style style:name="CE1" style:family="table-cell"><style:table-cell-properties fo:background-color="#eeeeee"/></style:style><style:style style:name="P7OP1" style:family="table-cell"><style:table-cell-properties fo:background-color="#ffff00"/></style:style></office:automatic-styles><office:body><office:text><text:sequence-decls/><text:p text:style-name="P1">lead</text:p><table:table table:name="T1"><table:table-column table:style-name="CO1"/><table:table-column table:style-name="CO1"/><table:table-row table:style-name="RO1"><table:table-cell table:style-name="P7OP1"><text:p>x</text:p></table:table-cell><table:table-cell table:style-name="CE1"><text:p>x</text:p></table:table-cell></table:table-row></table:table></office:text></office:body></office:document-content>"##;
        const V5_CELL_IN_PLACE: &str = r##"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:number="urn:oasis:names:tc:opendocument:xmlns:datastyle:1.0" office:version="1.4"><office:automatic-styles><style:style style:name="P1" style:family="paragraph"><style:paragraph-properties fo:margin-left="1in"/></style:style><style:style style:name="CO1" style:family="table-column"><style:table-column-properties style:column-width="2in"/></style:style><style:style style:name="RO1" style:family="table-row"><style:table-row-properties style:row-height="0.5in"/></style:style><style:style style:name="CE1" style:family="table-cell"><style:table-cell-properties fo:background-color="#ffff00"/></style:style></office:automatic-styles><office:body><office:text><text:sequence-decls/><text:p text:style-name="P1">lead</text:p><table:table table:name="T1"><table:table-column table:style-name="CO1"/><table:table-column table:style-name="CO1"/><table:table-row table:style-name="RO1"><table:table-cell table:style-name="CE1"><text:p>x</text:p></table:table-cell><table:table-cell><text:p>x</text:p></table:table-cell></table:table-row></table:table></office:text></office:body></office:document-content>"##;

        let paragraph_key = "style:paragraph-properties/fo:text-align";
        assert_eq!(
            changed_content(&run(&StyleOperation::SetNodeProperty {
                paragraph_path: vec![1],
                expected_style_name: "P1".to_owned(),
                assignment: assignment(paragraph_key, "end"),
            })),
            V5_PARAGRAPH_IN_PLACE
        );
        assert_eq!(
            changed_content(&run(&StyleOperation::SetNodeProperty {
                paragraph_path: vec![2],
                expected_style_name: "Standard".to_owned(),
                assignment: assignment(paragraph_key, "end"),
            })),
            V5_PARAGRAPH_COPY_ON_WRITE
        );
        assert_eq!(
            changed_content(&run(&StyleOperation::SetStyleProperty {
                style_name: "P1".to_owned(),
                assignment: assignment(paragraph_key, "end"),
            })),
            V5_PARAGRAPH_STYLE_MODE
        );

        let cell_automatic =
            format!("{PARA_P1}{COL_CO1}{ROW_RO1}{}", cell_style("CE1", "#eeeeee"));
        let shared = one_row_table(
            &cell_automatic,
            &format!("{}{}", cell(Some("CE1"), ""), cell(Some("CE1"), "")),
        );
        let lone = one_row_table(
            &cell_automatic,
            &format!("{}{}", cell(Some("CE1"), ""), cell(None, "")),
        );
        assert_eq!(
            changed_content(&run_on(
                &shared,
                &cell_styles("", ""),
                &set_cell(vec![2, 2, 0], "CE1", CELL_KEY, CELL_VALUE)
            )),
            V5_CELL_CLONE
        );
        assert_eq!(
            changed_content(&run_on(
                &lone,
                &cell_styles("", ""),
                &set_cell(vec![2, 2, 0], "CE1", CELL_KEY, CELL_VALUE)
            )),
            V5_CELL_IN_PLACE
        );
    }

    /// §2.3 第 1 點第三分支／§2.6 第 3 列：樣式名只在 styles.xml
    /// `office:styles`、只在 styles.xml `office:automatic-styles`、或懸空，
    /// 三者皆 `OPERATION_STYLE_NOT_FOUND`——**不**走 paragraph 的
    /// 「parent 指向 common style」分支。本母體 0 例（§2.7 `R-7`），
    /// 故為 fixture 見證。
    ///
    /// 紅案：把 clone 臂的 `in_auto.ok_or_else(…NOT_FOUND)` 改成「找不到就新建
    /// 一個空殼」，三案由拒轉成功。
    #[test]
    fn graphic樣式僅在styles或懸空即not_found() {
        let automatic = PARA_P1.to_owned();
        let body = lead_with(&format!(
            "{}{}{}",
            frame(Some("COMMONGRAPHIC"), "", &text_box(BOX_TEXT)),
            frame(Some("STYLESAUTO"), "", &text_box(BOX_TEXT)),
            frame(Some("GHOST"), "", &text_box(BOX_TEXT)),
        ));
        let content = graphic_content(&automatic, &body);
        let styles = graphic_styles(
            &graphic_style("COMMONGRAPHIC", "solid"),
            &graphic_style("STYLESAUTO", "none"),
        );

        for (index, name) in [(0usize, "COMMONGRAPHIC"), (1, "STYLESAUTO"), (2, "GHOST")] {
            assert_eq!(
                code_on(
                    &content,
                    &styles,
                    &set_frame(vec![1, index], name, GRAPHIC_KEY, GRAPHIC_VALUE)
                ),
                "OPERATION_STYLE_NOT_FOUND",
                "{name}"
            );
        }

        // 綠側：同形而樣式在 content `office:automatic-styles` 者走得通。
        let resolvable = graphic_content(
            &format!("{PARA_P1}{}", graphic_style("GR1", "solid")),
            &lead_with(&frame(Some("GR1"), "", &text_box(BOX_TEXT))),
        );
        assert_eq!(
            run_on(
                &resolvable,
                &styles,
                &set_frame(vec![1, 0], "GR1", GRAPHIC_KEY, GRAPHIC_VALUE)
            )
            .report
            .mode,
            "in-place"
        );
    }

    /// §2.6 第 6 列：content.xml 有兩個 `style:family="graphic"` 同名定義
    /// ⇒ `OPERATION_TARGET_AMBIGUOUS`（odf-core 回內部碼 `TARGET_DUPLICATE`，
    /// engine 既有臂對映之）。**ADR-0093 的 `resolve` 對新 family 自動生效，
    /// 本 ADR 不另立規則**——`resolve_family_style()` 逐 byte 未動。
    ///
    /// 同批釘 §2.8 第三個追加案：`graphic` 自動樣式與**同名 paragraph** 自動
    /// 樣式並存時**不**構成重複（family 相依的查找不串名），且兩個落點各改各的
    /// 定義、另一個逐 byte 不動。
    ///
    /// 紅案：在 `resolve_family_style()` 內為新 family 加特例（例如取第一個而
    /// 不計數），第一組斷言由重複碼轉成功。
    #[test]
    #[allow(non_snake_case)] // 測試名含公開診斷碼之字面
    fn graphic同名兩個回OPERATION_TARGET_AMBIGUOUS() {
        let gr1 = graphic_style("GR1", "solid");
        let gr1_other = graphic_style("GR1", "none");
        let styles = graphic_styles("", "");
        let lone = frame(Some("GR1"), "", &text_box(BOX_TEXT));

        // 兩個定義（內容相異）；再一案為三個定義。
        let duplicated = graphic_content(&format!("{PARA_P1}{gr1}{gr1_other}"), &lead_with(&lone));
        let triple = graphic_content(
            &format!("{PARA_P1}{gr1}{gr1_other}{gr1}"),
            &lead_with(&lone),
        );
        // clone 臂也拒：兩個使用者仍在臂之決定**之前**擋掉。
        let cloned = graphic_content(
            &format!("{PARA_P1}{gr1}{gr1_other}"),
            &lead_with(&format!("{lone}{lone}")),
        );
        for (label, content) in [
            ("兩個定義", &duplicated),
            ("三個定義", &triple),
            ("clone 臂", &cloned),
        ] {
            assert_eq!(
                code_on(
                    content,
                    &styles,
                    &set_frame(vec![1, 0], "GR1", GRAPHIC_KEY, GRAPHIC_VALUE)
                ),
                DUPLICATE_CODE,
                "{label}"
            );
        }

        // §2.8 第三個追加案：同名而不同 family 者**不**構成重複。
        let paragraph_gr1 = paragraph_style("GR1", "1in");
        let cross_family = graphic_content(
            &format!("{paragraph_gr1}{gr1}"),
            &format!(r#"<text:p text:style-name="GR1">lead{lone}</text:p>"#),
        );
        let from_frame = changed_content(&run_on(
            &cross_family,
            &styles,
            &set_frame(vec![1, 0], "GR1", GRAPHIC_KEY, GRAPHIC_VALUE),
        ));
        assert!(from_frame.contains(&paragraph_gr1), "paragraph GR1 被改動");
        assert!(from_frame.contains(concat!(
            r#"<style:style style:name="GR1" style:family="graphic">"#,
            r#"<style:graphic-properties draw:fill="solid" style:wrap="parallel"/>"#,
            r#"</style:style>"#,
        )));
        let from_paragraph = changed_content(&run_on(
            &cross_family,
            &styles,
            &StyleOperation::SetNodeProperty {
                paragraph_path: vec![1],
                expected_style_name: "GR1".to_owned(),
                assignment: assignment("style:paragraph-properties/fo:margin-left", "2in"),
            },
        ));
        assert!(from_paragraph.contains(&gr1), "graphic GR1 被改動");
        assert!(from_paragraph.contains(&paragraph_style("GR1", "2in")));
    }

    /// §2.6 第 11 列／§2.8 第四、五個追加案：frame 在 `draw:text-box` 內
    /// （frame-in-frame，母體 28 例）、frame 在 `table:table-cell` 內
    /// （母體 748 例）——路徑到得了即受理，行為同頂層 frame。
    ///
    /// 本測試的兩個位址各 **5 段**，是本批 fixture 最深者；導航對中介元素
    /// 無限制，本 ADR **不新增**深度或索引上限（工單池 `T-0094-3`）。
    ///
    /// 紅案：在 `navigate_paragraph()` 加一條「frame 的祖先須是 `office:text`
    /// 的直接子節點」之類的限制，兩案同時轉 `OPERATION_STYLE_TARGET_INVALID`。
    #[test]
    fn frame在text_box內與儲存格內皆受理() {
        let automatic = format!(
            "{PARA_P1}{COL_CO1}{ROW_RO1}{}{}{}",
            graphic_style("GRA", "none"),
            graphic_style("GR1", "solid"),
            graphic_style("GR2", "bitmap")
        );
        let inner_frame = frame(Some("GR1"), "", &text_box(BOX_TEXT));
        // frame 在 `draw:text-box` 內：1（text:p）→ 0（外層 frame）→
        // 0（text-box）→ 0（text:p）→ 0（內層 frame）。
        let nested = frame(
            Some("GRA"),
            "",
            &text_box(&format!(
                r#"<text:p text:style-name="P1">{inner_frame}</text:p>"#
            )),
        );
        // frame 在 `table:table-cell` 內：2（table）→ 2（列）→ 0（儲存格）→
        // 0（text:p）→ 0（frame）。
        let in_cell = format!(
            r#"<table:table-cell><text:p text:style-name="P1">{}</text:p></table:table-cell>"#,
            frame(Some("GR2"), "", &text_box(BOX_TEXT))
        );
        let body = format!(
            "{}{}",
            lead_with(&nested),
            table(
                &format!("{COLUMN}{COLUMN}"),
                &row(&format!("{in_cell}{}", cell(None, "")))
            ),
        );
        let content = graphic_content(&automatic, &body);
        let styles = graphic_styles("", "");

        let (part, text_root) = parsed(&content);
        for (label, path, name) in [
            ("frame in draw:text-box", vec![1usize, 0, 0, 0, 0], "GR1"),
            ("frame in table:table-cell", vec![2usize, 2, 0, 0, 0], "GR2"),
        ] {
            let node = node_at(&part, text_root, &path);
            assert!(is_element(&part.xot, node, DRAW_NAMESPACE, "frame"), "{label}");
            assert_eq!(
                landing_family(&part.xot, node),
                Some(StyleFamily::Graphic),
                "{label}"
            );
            let outcome = run_on(
                &content,
                &styles,
                &set_frame(path.clone(), name, GRAPHIC_KEY, GRAPHIC_VALUE),
            );
            // 行為同頂層 frame：單一使用者 ⇒ in-place。
            assert_eq!(outcome.report.mode, "in-place", "{label}");
            assert_eq!(
                outcome.report.matched_target,
                format!(
                    "paragraph-path:{}",
                    path.iter().map(ToString::to_string).collect::<Vec<_>>().join("/")
                ),
                "{label}"
            );
        }
    }

    /// §2.3 第 3 點／§2.6 第 12 列：`P7OP<n>` 的碰撞檢查跨**兩個 part**、
    /// **任一 family**；99 個全被佔用 ⇒ `OPERATION_STYLE_COW_EXHAUSTED`。
    /// fixture 依 §2.6 第 12 列同時含 `graphic` 與 paragraph family 的 `P7OP`。
    ///
    /// `style_name_taken()` **逐 byte 未動**：它本來就不比對 family，故對新
    /// family 逐字適用（§1.3 第 3 列）。
    ///
    /// 紅案：把配置器改成只查目標 family，第二個斷言會挑中 `P7OP50` 而非
    /// `P7OP99`；改成只查 content.xml，第一個斷言由耗盡轉成功。
    #[test]
    fn graphic之cow名稱配置跨part跨family() {
        let occupied_graphic: String = (1..50)
            .map(|index| graphic_style(&format!("P7OP{index}"), "none"))
            .collect();
        let occupied_paragraphs: String = (50..99)
            .map(|index| paragraph_style(&format!("P7OP{index}"), "1in"))
            .collect();
        let automatic = format!(
            "{PARA_P1}{}{occupied_graphic}{occupied_paragraphs}",
            graphic_style("GR1", "solid")
        );
        let lone = frame(Some("GR1"), "", &text_box(BOX_TEXT));
        let content = graphic_content(&automatic, &lead_with(&format!("{lone}{lone}")));

        // 99 個全被佔用（其中一個在 styles.xml）⇒ 耗盡。
        assert_eq!(
            code_on(
                &content,
                &graphic_styles(&paragraph_style("P7OP99", "1in"), ""),
                &set_frame(vec![1, 0], "GR1", GRAPHIC_KEY, GRAPHIC_VALUE)
            ),
            "OPERATION_STYLE_COW_EXHAUSTED"
        );

        // 放掉 styles.xml 那一個 ⇒ 配到 `P7OP99`。
        let outcome = run_on(
            &content,
            &graphic_styles("", ""),
            &set_frame(vec![1, 0], "GR1", GRAPHIC_KEY, GRAPHIC_VALUE),
        );
        assert_eq!(outcome.report.cow_style_name.as_deref(), Some("P7OP99"));
    }

    /// §2.1 第 6 點／§2.6 第 14 列：`reanchor_paragraph_style` 的落點**限
    /// paragraph family**。`draw:frame` 與 `table:table-cell` 位址皆回
    /// `OPERATION_STYLE_TARGET_INVALID`，即 v3 於 `55bf25b3` 之前的結局。
    ///
    /// **圍欄在任何前置條件讀取之前**，兩個構造分別見證：
    ///
    /// * frame 位址的 fixture 裡那個 frame **帶** `text:style-name="P1"`，
    ///   且請求的 `expected_style_name` 正是 `P1`、目標樣式 `P2` 存在——沒有
    ///   圍欄的話這條請求會**成功**（mode `reanchor`）而不是回別的錯誤碼；
    /// * cell 位址是 §2.10 第 8 項所量到的現況：自 `55bf25b3` 起它會走到儲存格、
    ///   再於讀 `text:style-name` 時失敗而回 `OPERATION_STYLE_PRECONDITION_MISMATCH`；
    ///   本圍欄把它**復原**為 `OPERATION_STYLE_TARGET_INVALID`。
    ///
    /// **綠側**：同一份 fixture 上的 paragraph 位址仍受理，
    /// 且 `set_style_properties` 對同一個 frame 位址**仍然**受理——圍欄住的是
    /// reanchor 自己的臂，不是共用導航器。
    ///
    /// 紅案：把圍欄移到讀 `text:style-name` **之後**，frame 那一案由
    /// `OPERATION_STYLE_TARGET_INVALID` 轉成功、cell 那一案轉
    /// `OPERATION_STYLE_PRECONDITION_MISMATCH`。
    #[test]
    #[allow(non_snake_case)] // 測試名含公開診斷碼之字面
    fn reanchor對frame與儲存格位址回OPERATION_STYLE_TARGET_INVALID() {
        let automatic = format!(
            "{PARA_P1}{COL_CO1}{ROW_RO1}{}{}",
            paragraph_style("P2", "2in"),
            graphic_style("GR1", "solid")
        );
        let body = format!(
            "{}{}",
            lead_with(&frame(
                Some("GR1"),
                r#" text:style-name="P1""#,
                &text_box(BOX_TEXT)
            )),
            table(
                &format!("{COLUMN}{COLUMN}"),
                &row(&format!("{}{}", cell(Some("CE1"), ""), cell(None, "")))
            ),
        );
        let content = graphic_content(&automatic, &body);
        let styles = graphic_styles("", "");
        let reanchor = |path: Vec<usize>| StyleOperation::ReanchorParagraph {
            paragraph_path: path,
            expected_style_name: "P1".to_owned(),
            style_name: "P2".to_owned(),
        };

        for (label, path) in [
            ("draw:frame 位址", vec![1usize, 0]),
            ("table:table-cell 位址", vec![2usize, 2, 0]),
        ] {
            assert_eq!(
                code_on(&content, &styles, &reanchor(path)),
                "OPERATION_STYLE_TARGET_INVALID",
                "{label}"
            );
        }

        // 綠側一：paragraph 位址仍受理。
        let outcome = run_on(&content, &styles, &reanchor(vec![1]));
        assert_eq!(outcome.report.mode, "reanchor");
        let after = changed_content(&outcome);
        assert_eq!(after.matches(r#"text:style-name="P2""#).count(), 1);
        // frame 上那個 `text:style-name="P1"` 未被動到。
        assert_eq!(after.matches(r#"text:style-name="P1""#).count(), 1);

        // 綠側二：`set_style_properties` 對同一個 frame 位址仍受理——圍欄住的是
        // reanchor 自己的臂，不是共用導航器對 `set_style_properties` 的受理面。
        assert_eq!(
            run_on(
                &content,
                &styles,
                &set_frame(vec![1, 0], "GR1", GRAPHIC_KEY, GRAPHIC_VALUE)
            )
            .report
            .mode,
            "in-place"
        );
    }

    // ---- ADR-0095：`table` family（§2.2、§2.3、§2.4、§2.6 全表）----

    /// `style:family="table"` 的自動樣式定義。`extra` 是 `style:style` 元素**自身**
    /// 的額外屬性（`style:master-page-name`／`style:parent-style-name`）；`width`
    /// 是 `style:width` 的值——與指派用的鍵（`table:align`）不同，故「原定義逐
    /// byte 未改」與「深複製」的比對不會被值域巧合掩蓋。
    ///
    /// 子元素只有 `style:table-properties`：母體之自動樣式子元素普查恰為它一種
    /// （6,621 個，§1.2 第 10 列），亦是 OASIS RelaxNG 對 `style:family="table"`
    /// 允許的唯一屬性元素（§2.4 第 1 點）。
    fn table_style(name: &str, extra: &str, width: &str) -> String {
        format!(
            concat!(
                r#"<style:style style:name="{}" style:family="table"{}>"#,
                r#"<style:table-properties style:width="{}"/></style:style>"#,
            ),
            name, extra, width
        )
    }

    /// `table:table`；`style_name` 為 `None` 時**不掛** `table:style-name`
    /// （§2.6 第 2 列之裸表格，本母體 0 例，故為 fixture 見證）。
    fn styled_table(name: &str, style_name: Option<&str>, inner: &str) -> String {
        let anchor = style_name.map_or_else(String::new, |value| {
            format!(r#" table:style-name="{value}""#)
        });
        format!(r#"<table:table table:name="{name}"{anchor}>{inner}</table:table>"#)
    }

    /// 兩欄一列、兩個裸儲存格。欄／列／儲存格皆**不掛** `table` family 的樣式，
    /// 故表格樣式的使用者母體只由 `table:table` 自己決定。
    fn plain_rows() -> String {
        format!(
            "{COLUMN}{COLUMN}{}",
            row(&format!("{}{}", cell(None, ""), cell(None, "")))
        )
    }

    /// 指派固定用 `table:align`——§1.1 的頭條需求句（「把這個表格置中」）就在
    /// 這個鍵上，母體 6,621 次、每個 `table` 樣式都有它。它是 **`table:` 前綴**：
    /// 一份只加了 `check_key_family()` 第四臂而未擴 `parse_property_key()` 前綴
    /// 表的落地，會在這個鍵上轉紅（§2.4 第 2 點之兩站點缺一即紅）。
    const TABLE_KEY: &str = "style:table-properties/table:align";
    const TABLE_VALUE: &str = "margins";

    fn set_table(path: Vec<usize>, expected: &str, key: &str, value: &str) -> StyleOperation {
        StyleOperation::SetNodeProperty {
            paragraph_path: path,
            expected_style_name: expected.to_owned(),
            assignment: assignment(key, value),
        }
    }

    /// content.xml 的 `office:automatic-styles` 根（使用者母體之繼承消費者容器）。
    fn auto_root_of(part: &ParsedPart) -> Node {
        find_descendant(
            &part.xot,
            part.document,
            OFFICE_NAMESPACE,
            "automatic-styles",
        )
        .expect("office:automatic-styles 存在")
    }

    /// §2.2／§2.6 第 2、9 列：family 由**落點元素**推導。`table:table` 為
    /// `table`，其引用屬性是 `table:style-name`——**與 `table:table-cell` 同一個
    /// 屬性名**，故同一份 fixture 上的儲存格仍推導為 `table-cell`、段落仍推導為
    /// `paragraph`：分辨力來自落點，不來自屬性名（§2.2 之承重論證）。
    ///
    /// 第 9 列：單一使用者 ⇒ in-place，且**不產生新樣式**、不重錨定。
    /// 第 2 列：表格無 `table:style-name`、或 `expected_style_name` 不等，皆
    /// `OPERATION_STYLE_PRECONDITION_MISMATCH`——**不新增「為裸表格建樣式」的
    /// 路徑**。
    ///
    /// 紅案：把 `landing_family()` 的 `table:table` 臂改回 `None`，第一組斷言即
    /// 由 `Some(Table)` 變 `None`，整條操作由 in-place 變
    /// `OPERATION_STYLE_TARGET_INVALID`。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0095 §4.14 逐字指名
    fn adr0095_table落點之table_family由落點推導() {
        let automatic = format!(
            "{PARA_P1}{COL_CO1}{ROW_RO1}{}{}",
            cell_style("CE1", "#eeeeee"),
            table_style("TB1", "", "6in")
        );
        let inner = format!(
            "{COLUMN}{COLUMN}{}",
            row(&format!("{}{}", cell(Some("CE1"), ""), cell(None, "")))
        );
        let body = format!(
            "{LEAD}{}{}",
            styled_table("T1", Some("TB1"), &inner),
            styled_table("T2", None, &plain_rows())
        );
        let content = cell_content(&automatic, &body);
        let styles = cell_styles("", "");
        let (part, text_root) = parsed(&content);

        // 先確認每個落點確實是所宣稱的元素——否則家族判定可能只是索引越界。
        for (label, path, namespace, local, family) in [
            ("text:p", vec![1usize], TEXT_NAMESPACE, "p", StyleFamily::Paragraph),
            ("table:table", vec![2usize], TABLE_NS, "table", StyleFamily::Table),
            (
                "table:table-cell",
                vec![2usize, 2, 0],
                TABLE_NS,
                "table-cell",
                StyleFamily::TableCell,
            ),
        ] {
            let node = node_at(&part, text_root, &path);
            assert!(is_element(&part.xot, node, namespace, local), "{label}");
            assert_eq!(landing_family(&part.xot, node), Some(family), "{label}");
        }
        assert_eq!(StyleFamily::Table.as_str(), "table");
        assert_eq!(StyleFamily::Table.reference(), (TABLE_NS, "style-name"));
        // 兩個 family 的引用屬性同名，這正是「family 由落點推導」要處理的事。
        assert_eq!(
            StyleFamily::Table.reference(),
            StyleFamily::TableCell.reference()
        );

        // 第 9 列：單一使用者 ⇒ in-place、無新樣式、目標未被重錨定。
        let outcome = run_on(
            &content,
            &styles,
            &set_table(vec![2], "TB1", TABLE_KEY, TABLE_VALUE),
        );
        assert_eq!(outcome.report.mode, "in-place");
        assert_eq!(outcome.report.cow_style_name, None);
        assert_eq!(outcome.report.changed_part, "content.xml");
        assert_eq!(outcome.report.matched_target, "paragraph-path:2");
        assert!(outcome.styles_bytes.is_none());
        let after = changed_content(&outcome);
        assert!(!after.contains(COW_PREFIX));
        assert!(after.contains(concat!(
            r#"<style:style style:name="TB1" style:family="table">"#,
            r#"<style:table-properties style:width="6in" table:align="margins"/>"#,
            r#"</style:style>"#,
        )));
        assert!(after.contains(r#"<table:table table:name="T1" table:style-name="TB1">"#));

        // 第 2 列：裸表格（無 `table:style-name`）與前置條件不符，兩案同碼。
        for (label, operation) in [
            ("裸表格", set_table(vec![3], "TB1", TABLE_KEY, TABLE_VALUE)),
            (
                "expected 不等",
                set_table(vec![2], "TB9", TABLE_KEY, TABLE_VALUE),
            ),
        ] {
            assert_eq!(
                code_on(&content, &styles, &operation),
                "OPERATION_STYLE_PRECONDITION_MISMATCH",
                "{label}"
            );
        }
    }

    /// §2.3 第 1 點／§2.6 第 8 列：使用者 > 1 ⇒ **必走 clone**，原定義逐 byte
    /// 未改，且**只有目標**被重錨定。兩類消費者各一案：另一個 `table:table`
    /// 共用同一個自動樣式；另一個自動樣式以它為 `style:parent-style-name`
    /// （繼承消費者）。
    ///
    /// **對照組是條件的一部分**（`BD-7`）：同形而少掉那個消費者的 fixture 必須
    /// 走 in-place——否則「走了 clone」可能只是本 family 一律 clone。
    ///
    /// 紅案：把 `style_user_count()` 的 `Table` 臂去掉 `inheritors` 一項，
    /// 繼承消費者那一案由 clone 變 in-place；把 clone 臂條件自「family ≠
    /// paragraph」改為列舉而漏掉 `Table`，兩案都掉進 paragraph 的 `else` 臂而
    /// 產出 `style:family="paragraph"` 的空殼。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0095 §4.14 逐字指名
    fn adr0095_共用table樣式走clone且原定義逐byte不變() {
        let definition = table_style("TB1", "", "6in");
        let automatic = format!("{PARA_P1}{COL_CO1}{ROW_RO1}{definition}");
        let two_tables = cell_content(
            &automatic,
            &format!(
                "{LEAD}{}{}",
                styled_table("T1", Some("TB1"), &plain_rows()),
                styled_table("T2", Some("TB1"), &plain_rows())
            ),
        );
        let inheritor = cell_content(
            &format!(
                "{automatic}{}",
                table_style("TB2", r#" style:parent-style-name="TB1""#, "3in")
            ),
            &format!("{LEAD}{}", styled_table("T1", Some("TB1"), &plain_rows())),
        );
        // 對照：同形而少掉那個消費者。
        let lone = cell_content(
            &automatic,
            &format!("{LEAD}{}", styled_table("T1", Some("TB1"), &plain_rows())),
        );
        let styles = cell_styles("", "");
        let operation = set_table(vec![2], "TB1", TABLE_KEY, TABLE_VALUE);

        assert_eq!(
            run_on(&lone, &styles, &operation).report.mode,
            "in-place",
            "對照組"
        );

        for (label, content) in [("兩個表格共用", &two_tables), ("繼承消費者", &inheritor)] {
            let outcome = run_on(content, &styles, &operation);
            assert_eq!(outcome.report.mode, "copy-on-write", "{label}");
            assert_eq!(
                outcome.report.cow_style_name.as_deref(),
                Some("P7OP1"),
                "{label}"
            );
            let after = changed_content(&outcome);
            // 原定義逐 byte 未改。
            assert!(after.contains(definition.as_str()), "{label}");
            // clone 是 `table` family，且深複製了原有的 `style:width`。
            assert!(
                after.contains(concat!(
                    r#"<style:style style:name="P7OP1" style:family="table">"#,
                    r#"<style:table-properties style:width="6in" table:align="margins"/>"#,
                    r#"</style:style>"#,
                )),
                "{label}"
            );
            // 僅目標重錨定。
            assert_eq!(
                after.matches(r#"table:style-name="P7OP1""#).count(),
                1,
                "{label}"
            );
        }

        // 共用案：另一個表格仍指向原樣式。
        let after = changed_content(&run_on(&two_tables, &styles, &operation));
        assert!(after.contains(r#"<table:table table:name="T1" table:style-name="P7OP1">"#));
        assert!(after.contains(r#"<table:table table:name="T2" table:style-name="TB1">"#));
    }

    /// §2.6 第 10 列／§1.4：clone **逐項保留**。`style:master-page-name` 是
    /// `style:style` 元素自身的屬性（本母體 86 例、69 份），它使該表格前強制
    /// 分頁到指定母版頁；`style:parent-style-name` 本母體 0 例，只有 fixture
    /// 見證（§2.7 `R-7`）。兩者連同原有的 `style:table-properties` 子元素一併
    /// 深複製，且**不**新增指向原自動樣式的 parent 連結。
    ///
    /// 紅案：把 clone 改成「新建空殼＋parent 指向原樣式」（即 paragraph 的
    /// `else` 臂），`style:master-page-name` 與原 parent 兩項同時消失，
    /// 而 `style:parent-style-name="TB1"` 出現。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0095 §4.14 逐字指名
    fn adr0095_clone保留style_master_page_name與parent() {
        let extra = r#" style:master-page-name="Landscape" style:parent-style-name="TableCommon""#;
        let definition = table_style("TB1", extra, "6in");
        let automatic = format!("{PARA_P1}{COL_CO1}{ROW_RO1}{definition}");
        let content = cell_content(
            &automatic,
            &format!(
                "{LEAD}{}{}",
                styled_table("T1", Some("TB1"), &plain_rows()),
                styled_table("T2", Some("TB1"), &plain_rows())
            ),
        );
        let common = concat!(
            r#"<style:style style:name="TableCommon" style:family="table">"#,
            r#"<style:table-properties fo:margin-left="0.2cm"/></style:style>"#,
        );
        let styles = cell_styles(common, "");

        let outcome = run_on(
            &content,
            &styles,
            &set_table(vec![2], "TB1", TABLE_KEY, TABLE_VALUE),
        );
        assert_eq!(outcome.report.mode, "copy-on-write");
        assert_eq!(outcome.report.cow_style_name.as_deref(), Some("P7OP1"));
        // styles.xml 未宣告重寫。
        assert!(outcome.styles_bytes.is_none());
        let after = changed_content(&outcome);

        // clone 逐項保留，且指派落在同一個屬性元素上。
        assert!(after.contains(concat!(
            r#"<style:style style:name="P7OP1" style:family="table""#,
            r#" style:master-page-name="Landscape" style:parent-style-name="TableCommon">"#,
            r#"<style:table-properties style:width="6in" table:align="margins"/>"#,
            r#"</style:style>"#,
        )));
        // **不**新增指向原自動樣式的 parent 連結。
        assert!(!after.contains(r#"style:parent-style-name="TB1""#));
        // 原定義逐 byte 未改。
        assert!(after.contains(definition.as_str()));
        // 另一個表格零變化。
        assert!(after.contains(r#"<table:table table:name="T2" table:style-name="TB1">"#));
        assert_eq!(after.matches(r#"table:style-name="P7OP1""#).count(), 1);
    }

    /// §2.4 第 1 點／§2.6 第 4 列：`table` 之鍵白名單是**一個元素段 ×
    /// 三個前綴**——`style:table-properties` × `{fo, style, table}`。
    ///
    /// 綠側**逐前綴普查**，且分兩批：前十三個是母體實測之十二種屬性
    /// （§1.2 第 11 列）加 `R-5` 需求鍵集內的 `fo:margin-right`；後三個是
    /// **母體未出現**而形狀合乎白名單者。後三個才是「元素段 × 前綴」的見證：
    /// 一份把本臂寫成逐鍵列舉的落地（工單池 `T-0095-1` 具名之錯誤——它能通過
    /// 每一條判準，因為判準的受理半邊封閉於**前綴**而非鍵）在後三個上轉紅，
    /// 而前十三個照樣綠。
    ///
    /// 紅側：§2.6 第 4 列逐字四案，另加三個前綴在
    /// `parse_property_key()` 表內、但不在本白名單者，與兩個元素段不符者。
    ///
    /// 紅案：把 `Table` 臂的 `element_segment` 判斷改成 `true`，
    /// `style:table-cell-properties/fo:border` 與
    /// `style:paragraph-properties/fo:text-align` 由拒轉受理；把 prefix 集合寫成
    /// `{fo, style}`（漏 `table`），綠側首案即轉紅。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0095 §4.14 逐字指名
    fn adr0095_table鍵白名單一元素段與三前綴() {
        let automatic = format!(
            "{PARA_P1}{COL_CO1}{ROW_RO1}{}",
            table_style("TB1", "", "6in")
        );
        let content = cell_content(
            &automatic,
            &format!("{LEAD}{}", styled_table("T1", Some("TB1"), &plain_rows())),
        );
        let styles = cell_styles("", "");
        let at_table = |key: &str, value: &str| set_table(vec![2], "TB1", key, value);

        for (key, value) in [
            // 母體實測之十二種屬性，三個前綴皆有代表。
            ("style:table-properties/table:align", "margins"),
            ("style:table-properties/style:width", "12cm"),
            ("style:table-properties/style:writing-mode", "lr-tb"),
            ("style:table-properties/fo:margin-left", "1cm"),
            ("style:table-properties/fo:margin-bottom", "0.5cm"),
            ("style:table-properties/fo:margin-top", "0.5cm"),
            ("style:table-properties/style:rel-width", "80%"),
            ("style:table-properties/fo:break-before", "page"),
            ("style:table-properties/style:may-break-between-rows", "false"),
            ("style:table-properties/style:page-number", "3"),
            ("style:table-properties/fo:break-after", "auto"),
            ("style:table-properties/fo:background-color", "#ffff00"),
            // `R-5` 需求鍵集之第十鍵，母體 0 例。
            ("style:table-properties/fo:margin-right", "1cm"),
            // 母體未出現而形狀合乎白名單者——逐鍵列舉的落地在此三個上轉紅。
            ("style:table-properties/table:border-model", "collapsing"),
            ("style:table-properties/style:shadow", "none"),
            ("style:table-properties/fo:keep-with-next", "always"),
        ] {
            assert_eq!(
                run_on(&content, &styles, &at_table(key, value)).report.mode,
                "in-place",
                "{key}"
            );
        }

        for key in [
            // §2.6 第 4 列逐字四案。
            "style:table-properties/svg:width",
            "style:table-properties/loext:x",
            "style:table-cell-properties/fo:border",
            "style:paragraph-properties/fo:text-align",
            // 前綴在 `parse_property_key()` 表內、不在本白名單者。
            "style:table-properties/text:display",
            "style:table-properties/draw:fill",
            "style:table-properties/svg:stroke-color",
            // 元素段不符者（`table` family 之屬性元素只有一個）。
            "style:table-row-properties/style:row-height",
            "style:graphic-properties/style:wrap",
        ] {
            assert_eq!(
                code_on(&content, &styles, &at_table(key, "x")),
                "OPERATION_STYLE_KEY_UNSUPPORTED",
                "{key}"
            );
        }
    }

    /// §2.6 第 5 列：`parse_property_key()` 的前綴表加入 `table` **未外溢**到
    /// paragraph／`table-cell`／`graphic` 三個既有落點的受理面。
    ///
    /// 這是 `M-c` 兩個站點之補償關係的見證：只做前綴表而不做 `check_key_family()`
    /// 的第四臂與另三臂之明確列舉，第一組斷言即轉紅（三個既有落點各靜默多受理
    /// 一個 `table:` 前綴的鍵）。
    ///
    /// 綠側兩層：三個既有落點今日之受理鍵逐一仍受理（受理面與 v6 相同）；且
    /// **同一份 fixture** 上的 `table` 落點確實受理 `table:align`——否則「回
    /// `KEY_UNSUPPORTED`」可能只是本 fixture 一律拒絕 `table:` 前綴。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0095 §4.14 逐字指名
    fn adr0095_table前綴未擴paragraph_table_cell與graphic之受理() {
        let automatic = format!(
            "{PARA_P1}{COL_CO1}{ROW_RO1}{}{}{}",
            cell_style("CE1", "#eeeeee"),
            graphic_style("GR1", "solid"),
            table_style("TB1", "", "6in")
        );
        let inner = format!(
            "{COLUMN}{COLUMN}{}",
            row(&format!("{}{}", cell(Some("CE1"), ""), cell(None, "")))
        );
        let body = format!(
            "{}{}",
            lead_with(&frame(Some("GR1"), "", &text_box(BOX_TEXT))),
            styled_table("T1", Some("TB1"), &inner)
        );
        let content = graphic_content(&automatic, &body);
        let styles = graphic_styles("", "");
        let at = |path: Vec<usize>, expected: &str, key: &str, value: &str| {
            StyleOperation::SetNodeProperty {
                paragraph_path: path,
                expected_style_name: expected.to_owned(),
                assignment: assignment(key, value),
            }
        };

        // 三個既有落點 × 五個 `table:` 前綴的鍵，一律 `KEY_UNSUPPORTED`。
        for (label, path, expected) in [
            ("paragraph", vec![1usize], "P1"),
            ("graphic", vec![1usize, 0], "GR1"),
            ("table-cell", vec![2usize, 2, 0], "CE1"),
        ] {
            for key in [
                "style:table-properties/table:align",
                "style:paragraph-properties/table:align",
                "style:table-cell-properties/table:align",
                "style:graphic-properties/table:align",
                "style:text-properties/table:align",
            ] {
                assert_eq!(
                    code_on(
                        &content,
                        &styles,
                        &at(path.clone(), expected, key, "margins")
                    ),
                    "OPERATION_STYLE_KEY_UNSUPPORTED",
                    "{label} {key}"
                );
            }
        }

        // 綠側一：三個既有落點之受理鍵逐一仍受理。
        for (label, path, expected, key, value) in [
            (
                "paragraph",
                vec![1usize],
                "P1",
                "style:paragraph-properties/fo:text-align",
                "end",
            ),
            (
                "paragraph",
                vec![1usize],
                "P1",
                "style:paragraph-properties/style:writing-mode",
                "lr-tb",
            ),
            (
                "paragraph",
                vec![1usize],
                "P1",
                "style:text-properties/svg:stroke-color",
                "red",
            ),
            (
                "paragraph",
                vec![1usize],
                "P1",
                "style:text-properties/text:display",
                "true",
            ),
            (
                "graphic",
                vec![1usize, 0],
                "GR1",
                "style:graphic-properties/style:wrap",
                "parallel",
            ),
            (
                "graphic",
                vec![1usize, 0],
                "GR1",
                "style:graphic-properties/draw:fill",
                "none",
            ),
            (
                "table-cell",
                vec![2usize, 2, 0],
                "CE1",
                "style:table-cell-properties/fo:background-color",
                "yellow",
            ),
            (
                "table-cell",
                vec![2usize, 2, 0],
                "CE1",
                "style:table-cell-properties/style:vertical-align",
                "top",
            ),
        ] {
            assert_eq!(
                run_on(&content, &styles, &at(path, expected, key, value))
                    .report
                    .mode,
                "in-place",
                "{label} {key}"
            );
        }

        // 綠側二：同一份 fixture 上的 `table` 落點確實受理 `table:align`。
        assert_eq!(
            run_on(
                &content,
                &styles,
                &set_table(vec![2], "TB1", TABLE_KEY, TABLE_VALUE)
            )
            .report
            .mode,
            "in-place"
        );
    }

    /// §2.1 第 2 點／§2.6 第 1 列：`table:table` **以外**的 `table:style-name`
    /// 載體不受理為落點。`table:style-name` 被五種元素攜帶（§2.2）；本測試把
    /// 除 `table:table`（本 ADR 受理）與 `table:table-cell`（ADR-0092 已受理）
    /// 外的三種逐一釘住，另加本 ADR 補的兩個新合成紅案
    /// `table:table-header-rows` 與 `draw:text-box`。
    ///
    /// **綠側是條件的一部分**（`BD-7`）：同一份 fixture 上的 `table:table` 與
    /// `table:table-cell` 必須被受理且推導出各自的 family，否則「回圍欄碼」
    /// 可能只是導航對這份文件一律失敗。
    ///
    /// 紅案：把 `table:table-row`（或另四個之一）加進 `landing_family()`，
    /// 該案的三個斷言（family、導航器、整條操作）同時轉紅。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0095 §4.14 逐字指名
    fn adr0095_table以外之table_style_name載體不受理為落點() {
        let automatic = format!(
            "{PARA_P1}{COL_CO1}{ROW_RO1}{}{}{}",
            cell_style("CE1", "#eeeeee"),
            graphic_style("GR1", "solid"),
            table_style("TB1", "", "6in")
        );
        let header = format!(
            "<table:table-header-rows>{}</table:table-header-rows>",
            row(&format!("{}{}", cell(None, ""), cell(None, "")))
        );
        let inner = format!(
            "{COLUMN}{COLUMN}{header}{}",
            row(&format!(
                "{}{}",
                cell(
                    Some("CE1"),
                    r#" table:number-columns-spanned="2" table:number-rows-spanned="1""#
                ),
                covered_cell("CE1")
            ))
        );
        let body = format!(
            "{}{}",
            lead_with(&frame(Some("GR1"), "", &text_box(BOX_TEXT))),
            styled_table("T1", Some("TB1"), &inner)
        );
        let content = graphic_content(&automatic, &body);
        let styles = graphic_styles("", "");
        let (part, text_root) = parsed(&content);

        for (label, path, namespace, local) in [
            ("table:table-column", vec![2usize, 0], TABLE_NS, "table-column"),
            (
                "table:table-header-rows",
                vec![2usize, 2],
                TABLE_NS,
                "table-header-rows",
            ),
            ("table:table-row", vec![2usize, 3], TABLE_NS, "table-row"),
            (
                "table:covered-table-cell",
                vec![2usize, 3, 1],
                TABLE_NS,
                "covered-table-cell",
            ),
            ("draw:text-box", vec![1usize, 0, 0], DRAW_NAMESPACE, "text-box"),
        ] {
            let node = node_at(&part, text_root, &path);
            assert!(is_element(&part.xot, node, namespace, local), "{label}");
            assert_eq!(landing_family(&part.xot, node), None, "{label}");
            let error = navigate_paragraph(&part.xot, text_root, &path)
                .expect_err(&format!("{label} 落點必須被拒"));
            assert_eq!(
                error.diagnostic().code,
                "OPERATION_STYLE_TARGET_INVALID",
                "{label}"
            );
            // 整條操作也必須回同一個碼，而不是在更後面的某處失敗。
            assert_eq!(
                code_on(
                    &content,
                    &styles,
                    &set_table(path, "TB1", TABLE_KEY, TABLE_VALUE)
                ),
                "OPERATION_STYLE_TARGET_INVALID",
                "{label}"
            );
        }

        // 綠側：同一份 fixture 上的兩個受理落點，各自推導出自己的 family。
        for (label, path, family) in [
            ("table:table", vec![2usize], StyleFamily::Table),
            (
                "table:table-cell",
                vec![2usize, 3, 0],
                StyleFamily::TableCell,
            ),
        ] {
            let node = node_at(&part, text_root, &path);
            assert_eq!(landing_family(&part.xot, node), Some(family), "{label}");
        }
        assert_eq!(
            run_on(
                &content,
                &styles,
                &set_table(vec![2], "TB1", TABLE_KEY, TABLE_VALUE)
            )
            .report
            .mode,
            "in-place"
        );
    }

    /// §2.2／§2.6 第 7 列：`table` 之使用者母體以**載體元素種類**封閉——只數
    /// `table:table`，不數任一攜帶 `table:style-name` 的元素。
    ///
    /// fixture 讓同一個名字 `SHARED` 同時是 `table` 與 `table-cell` 的自動樣式，
    /// 各有自己的使用者（schema 不禁止同名，故規則以 family 封閉而非以命名慣例
    /// ——§2.2）。表格只有一個 ⇒ 表格落點走 **in-place**；兩個儲存格共用同名的
    /// `table-cell` 樣式 ⇒ 儲存格落點走 clone。兩個母體互不折入。
    ///
    /// **對照組是條件的一部分**：真正多一個 `table:table` 載體時母體確實漲到 2、
    /// 臂確實變成 clone，否則「in-place」可能只是本 family 一律 in-place。
    ///
    /// 紅案：把母體寫成「導覽根下任一元素之 `table:style-name` 等於該名者」，
    /// 兩個儲存格被折進表格的母體 ⇒ 第一組的 `style_user_count` 由 1 變 3、
    /// 臂由 in-place 變 copy-on-write。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0095 §4.14 逐字指名
    fn adr0095_table使用者母體以載體種類封閉不計同名cell樣式() {
        let table_definition = table_style("SHARED", "", "6in");
        let cell_definition = cell_style("SHARED", "#eeeeee");
        let automatic =
            format!("{PARA_P1}{COL_CO1}{ROW_RO1}{cell_definition}{table_definition}");
        let inner = format!(
            "{COLUMN}{COLUMN}{}",
            row(&format!(
                "{}{}",
                cell(Some("SHARED"), ""),
                cell(Some("SHARED"), "")
            ))
        );
        let one_table = cell_content(
            &automatic,
            &format!("{LEAD}{}", styled_table("T1", Some("SHARED"), &inner)),
        );
        let two_tables = cell_content(
            &automatic,
            &format!(
                "{LEAD}{}{}",
                styled_table("T1", Some("SHARED"), &inner),
                styled_table("T2", Some("SHARED"), &plain_rows())
            ),
        );
        let styles = cell_styles("", "");

        // 母體逐 family 量：`table` 只數 `table:table`（1 個），
        // `table-cell` 數兩個儲存格（2 個）。
        let (part, text_root) = parsed(&one_table);
        let auto_root = auto_root_of(&part);
        assert_eq!(
            style_user_count(&part.xot, text_root, auto_root, "SHARED", StyleFamily::Table),
            1
        );
        assert_eq!(
            style_user_count(
                &part.xot,
                text_root,
                auto_root,
                "SHARED",
                StyleFamily::TableCell
            ),
            2
        );

        // 第 7 列：表格落點 ⇒ in-place，不計儲存格。
        let outcome = run_on(
            &one_table,
            &styles,
            &set_table(vec![2], "SHARED", TABLE_KEY, TABLE_VALUE),
        );
        assert_eq!(outcome.report.mode, "in-place");
        let after = changed_content(&outcome);
        assert!(!after.contains(COW_PREFIX));
        // 只有 `table` family 的定義被改。
        assert!(after.contains(concat!(
            r#"<style:style style:name="SHARED" style:family="table">"#,
            r#"<style:table-properties style:width="6in" table:align="margins"/>"#,
            r#"</style:style>"#,
        )));
        // 儲存格樣式定義與其兩處引用逐 byte 不動（表格自己那一處亦未重錨定）。
        assert!(after.contains(cell_definition.as_str()));
        assert_eq!(after.matches(r#"table:style-name="SHARED""#).count(), 3);

        // 對照：第二個 `table:table` 使母體成 2 ⇒ clone。
        let (two, two_root) = parsed(&two_tables);
        assert_eq!(
            style_user_count(
                &two.xot,
                two_root,
                auto_root_of(&two),
                "SHARED",
                StyleFamily::Table
            ),
            2
        );
        assert_eq!(
            run_on(
                &two_tables,
                &styles,
                &set_table(vec![2], "SHARED", TABLE_KEY, TABLE_VALUE)
            )
            .report
            .mode,
            "copy-on-write"
        );

        // 綠側：同名之 `table-cell` 落點仍以自己的母體決定臂（兩個儲存格共用
        // ⇒ clone），且 clone 出的是 `table-cell` family——同名不串 family。
        let cell_outcome = run_on(
            &one_table,
            &styles,
            &set_cell(vec![2, 2, 0], "SHARED", CELL_KEY, CELL_VALUE),
        );
        assert_eq!(cell_outcome.report.mode, "copy-on-write");
        assert!(changed_content(&cell_outcome)
            .contains(r#"<style:style style:name="P7OP1" style:family="table-cell">"#));
    }

    /// §2.6 第 13 列：paragraph／`table-cell`／`graphic` 三個既有落點之輸出與
    /// v6 **逐 byte 相同**（§2.1 第 1 點之逐 byte 契約）。
    ///
    /// 下面七個字面是在釘選 revision（`ADR-0095` 落地前的 v6 樹）上以同樣的輸入
    /// 實跑而得，逐字抄入；本測試把它們與落地後的輸出逐 byte 比對。既有的
    /// 「必跑，不改」測試釘的是**性質**，本測試釘的是 **bytes**。
    ///
    /// 七案：paragraph node 模式之 in-place、paragraph node 模式之 CoW
    /// （凍結的 `else` 臂）、paragraph `style-name` 模式、`table-cell` 之 clone、
    /// `table-cell` 之 in-place、`graphic` 之 clone、`graphic` 之 in-place。
    /// 其中前五案之期望值與 `adr0094_paragraph與table_cell落點之輸出與v5逐byte相同`
    /// 之 v5 字面逐 byte 相同——那正是 `ADR-0094` 對那三個 family 亦未移動輸出的
    /// 事實，本測試獨立取得它。
    ///
    /// 紅案：任何一處改到 paragraph 的 `else` 臂、`table-cell`／`graphic` 的
    /// clone 臂、in-place 條件、或 `parse_property_key()` 對既有五個前綴的對映，
    /// 本測試即逐 byte 轉紅。
    #[test]
    #[allow(non_snake_case)] // 測試名由 ADR-0095 §4.14 逐字指名
    fn adr0095_paragraph_table_cell與graphic落點之輸出與v6逐byte相同() {
        const V6_PARAGRAPH_IN_PLACE: &str = r##"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" office:version="1.4"><office:automatic-styles><style:style style:name="P1" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:text-align="end"/></style:style></office:automatic-styles><office:body><office:text><text:h text:style-name="Heading_20_1" text:outline-level="1">標題</text:h><text:p text:style-name="P1">自動樣式段</text:p><text:p text:style-name="Standard">共用一</text:p><text:p text:style-name="Standard">共用二</text:p></office:text></office:body></office:document-content>"##;
        const V6_PARAGRAPH_COPY_ON_WRITE: &str = r##"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" office:version="1.4"><office:automatic-styles><style:style style:name="P1" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:text-align="center"/></style:style><style:style style:name="P7OP1" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:text-align="end"/></style:style></office:automatic-styles><office:body><office:text><text:h text:style-name="Heading_20_1" text:outline-level="1">標題</text:h><text:p text:style-name="P1">自動樣式段</text:p><text:p text:style-name="P7OP1">共用一</text:p><text:p text:style-name="Standard">共用二</text:p></office:text></office:body></office:document-content>"##;
        const V6_PARAGRAPH_STYLE_MODE: &str = r##"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" office:version="1.4"><office:automatic-styles><style:style style:name="P1" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:text-align="end"/></style:style></office:automatic-styles><office:body><office:text><text:h text:style-name="Heading_20_1" text:outline-level="1">標題</text:h><text:p text:style-name="P1">自動樣式段</text:p><text:p text:style-name="Standard">共用一</text:p><text:p text:style-name="Standard">共用二</text:p></office:text></office:body></office:document-content>"##;
        const V6_CELL_CLONE: &str = r##"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:number="urn:oasis:names:tc:opendocument:xmlns:datastyle:1.0" office:version="1.4"><office:automatic-styles><style:style style:name="P1" style:family="paragraph"><style:paragraph-properties fo:margin-left="1in"/></style:style><style:style style:name="CO1" style:family="table-column"><style:table-column-properties style:column-width="2in"/></style:style><style:style style:name="RO1" style:family="table-row"><style:table-row-properties style:row-height="0.5in"/></style:style><style:style style:name="CE1" style:family="table-cell"><style:table-cell-properties fo:background-color="#eeeeee"/></style:style><style:style style:name="P7OP1" style:family="table-cell"><style:table-cell-properties fo:background-color="#ffff00"/></style:style></office:automatic-styles><office:body><office:text><text:sequence-decls/><text:p text:style-name="P1">lead</text:p><table:table table:name="T1"><table:table-column table:style-name="CO1"/><table:table-column table:style-name="CO1"/><table:table-row table:style-name="RO1"><table:table-cell table:style-name="P7OP1"><text:p>x</text:p></table:table-cell><table:table-cell table:style-name="CE1"><text:p>x</text:p></table:table-cell></table:table-row></table:table></office:text></office:body></office:document-content>"##;
        const V6_CELL_IN_PLACE: &str = r##"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:number="urn:oasis:names:tc:opendocument:xmlns:datastyle:1.0" office:version="1.4"><office:automatic-styles><style:style style:name="P1" style:family="paragraph"><style:paragraph-properties fo:margin-left="1in"/></style:style><style:style style:name="CO1" style:family="table-column"><style:table-column-properties style:column-width="2in"/></style:style><style:style style:name="RO1" style:family="table-row"><style:table-row-properties style:row-height="0.5in"/></style:style><style:style style:name="CE1" style:family="table-cell"><style:table-cell-properties fo:background-color="#ffff00"/></style:style></office:automatic-styles><office:body><office:text><text:sequence-decls/><text:p text:style-name="P1">lead</text:p><table:table table:name="T1"><table:table-column table:style-name="CO1"/><table:table-column table:style-name="CO1"/><table:table-row table:style-name="RO1"><table:table-cell table:style-name="CE1"><text:p>x</text:p></table:table-cell><table:table-cell><text:p>x</text:p></table:table-cell></table:table-row></table:table></office:text></office:body></office:document-content>"##;
        const V6_GRAPHIC_CLONE: &str = r##"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" office:version="1.4"><office:automatic-styles><style:style style:name="P1" style:family="paragraph"><style:paragraph-properties fo:margin-left="1in"/></style:style><style:style style:name="GR1" style:family="graphic"><style:graphic-properties draw:fill="solid"/></style:style><style:style style:name="P7OP1" style:family="graphic"><style:graphic-properties draw:fill="solid" style:wrap="parallel"/></style:style></office:automatic-styles><office:body><office:text><text:sequence-decls/><text:p text:style-name="P1">lead<draw:frame draw:style-name="P7OP1" text:anchor-type="paragraph" svg:width="2cm" svg:height="1cm"><draw:text-box><text:p>t</text:p></draw:text-box></draw:frame><draw:custom-shape draw:style-name="GR1" text:anchor-type="paragraph"><text:p>s</text:p></draw:custom-shape></text:p></office:text></office:body></office:document-content>"##;
        const V6_GRAPHIC_IN_PLACE: &str = r##"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" office:version="1.4"><office:automatic-styles><style:style style:name="P1" style:family="paragraph"><style:paragraph-properties fo:margin-left="1in"/></style:style><style:style style:name="GR1" style:family="graphic"><style:graphic-properties draw:fill="solid" style:wrap="parallel"/></style:style></office:automatic-styles><office:body><office:text><text:sequence-decls/><text:p text:style-name="P1">lead<draw:frame draw:style-name="GR1" text:anchor-type="paragraph" svg:width="2cm" svg:height="1cm"><draw:text-box><text:p>t</text:p></draw:text-box></draw:frame></text:p></office:text></office:body></office:document-content>"##;

        let paragraph_key = "style:paragraph-properties/fo:text-align";
        assert_eq!(
            changed_content(&run(&StyleOperation::SetNodeProperty {
                paragraph_path: vec![1],
                expected_style_name: "P1".to_owned(),
                assignment: assignment(paragraph_key, "end"),
            })),
            V6_PARAGRAPH_IN_PLACE
        );
        assert_eq!(
            changed_content(&run(&StyleOperation::SetNodeProperty {
                paragraph_path: vec![2],
                expected_style_name: "Standard".to_owned(),
                assignment: assignment(paragraph_key, "end"),
            })),
            V6_PARAGRAPH_COPY_ON_WRITE
        );
        assert_eq!(
            changed_content(&run(&StyleOperation::SetStyleProperty {
                style_name: "P1".to_owned(),
                assignment: assignment(paragraph_key, "end"),
            })),
            V6_PARAGRAPH_STYLE_MODE
        );

        let cell_automatic =
            format!("{PARA_P1}{COL_CO1}{ROW_RO1}{}", cell_style("CE1", "#eeeeee"));
        let cell_shared = one_row_table(
            &cell_automatic,
            &format!("{}{}", cell(Some("CE1"), ""), cell(Some("CE1"), "")),
        );
        let cell_lone = one_row_table(
            &cell_automatic,
            &format!("{}{}", cell(Some("CE1"), ""), cell(None, "")),
        );
        assert_eq!(
            changed_content(&run_on(
                &cell_shared,
                &cell_styles("", ""),
                &set_cell(vec![2, 2, 0], "CE1", CELL_KEY, CELL_VALUE)
            )),
            V6_CELL_CLONE
        );
        assert_eq!(
            changed_content(&run_on(
                &cell_lone,
                &cell_styles("", ""),
                &set_cell(vec![2, 2, 0], "CE1", CELL_KEY, CELL_VALUE)
            )),
            V6_CELL_IN_PLACE
        );

        let graphic_automatic = format!("{PARA_P1}{}", graphic_style("GR1", "solid"));
        let graphic_shared = graphic_content(
            &graphic_automatic,
            &lead_with(&format!(
                "{}{}",
                frame(Some("GR1"), "", &text_box(BOX_TEXT)),
                custom_shape("GR1")
            )),
        );
        let graphic_lone = graphic_content(
            &graphic_automatic,
            &lead_with(&frame(Some("GR1"), "", &text_box(BOX_TEXT))),
        );
        assert_eq!(
            changed_content(&run_on(
                &graphic_shared,
                &graphic_styles("", ""),
                &set_frame(vec![1, 0], "GR1", GRAPHIC_KEY, GRAPHIC_VALUE)
            )),
            V6_GRAPHIC_CLONE
        );
        assert_eq!(
            changed_content(&run_on(
                &graphic_lone,
                &graphic_styles("", ""),
                &set_frame(vec![1, 0], "GR1", GRAPHIC_KEY, GRAPHIC_VALUE)
            )),
            V6_GRAPHIC_IN_PLACE
        );
    }

    /// §2.3 第 1 點第三分支／§2.6 第 3 列：表格樣式名只在 styles.xml
    /// `office:styles`、只在 styles.xml `office:automatic-styles`、或懸空，
    /// 三者皆 `OPERATION_STYLE_NOT_FOUND`。本母體 0 例（§1.2 第 3 列之 (b)／
    /// 懸空／multi-hit 皆 0），故為合成見證。
    ///
    /// 紅案：把 clone 臂的 `in_auto.ok_or_else(…NOT_FOUND)` 改成「找不到就新建
    /// 一個空殼」，三案由拒轉成功。
    #[test]
    fn table樣式僅在styles或懸空即not_found() {
        let automatic = format!("{PARA_P1}{COL_CO1}{ROW_RO1}");
        let body = format!(
            "{LEAD}{}{}{}",
            styled_table("T1", Some("COMMONTABLE"), &plain_rows()),
            styled_table("T2", Some("STYLESAUTO"), &plain_rows()),
            styled_table("T3", Some("GHOST"), &plain_rows())
        );
        let content = cell_content(&automatic, &body);
        let styles = cell_styles(
            &table_style("COMMONTABLE", "", "6in"),
            &table_style("STYLESAUTO", "", "3in"),
        );

        for (index, name) in [(2usize, "COMMONTABLE"), (3, "STYLESAUTO"), (4, "GHOST")] {
            assert_eq!(
                code_on(
                    &content,
                    &styles,
                    &set_table(vec![index], name, TABLE_KEY, TABLE_VALUE)
                ),
                "OPERATION_STYLE_NOT_FOUND",
                "{name}"
            );
        }

        // 綠側：同形而樣式在 content `office:automatic-styles` 者走得通。
        let resolvable = cell_content(
            &format!("{automatic}{}", table_style("TB1", "", "6in")),
            &format!("{LEAD}{}", styled_table("T1", Some("TB1"), &plain_rows())),
        );
        assert_eq!(
            run_on(
                &resolvable,
                &styles,
                &set_table(vec![2], "TB1", TABLE_KEY, TABLE_VALUE)
            )
            .report
            .mode,
            "in-place"
        );
    }

    /// §2.6 第 6 列：content.xml 有兩個 `style:family="table"` 同名定義
    /// ⇒ `OPERATION_TARGET_AMBIGUOUS`（odf-core 回內部碼 `TARGET_DUPLICATE`，
    /// engine 既有臂對映之）。**`ADR-0093` 的 `resolve` 對新 family 自動生效，
    /// 本 ADR 不另立規則**——`resolve_family_style()` 逐 byte 未動。
    ///
    /// 真實母體有見證（212 群／99 份，§1.2 第 8 列），惟 `R-3` 只取每份文件的
    /// 第一個表格而量得 0，故本測試以合成 fixture 釘（§2.6 第 6 列之括號）。
    ///
    /// 紅案：在 `resolve_family_style()` 內為 `Table` 加特例（例如取第一個而不
    /// 計數），第一組斷言由重複碼轉成功。
    #[test]
    #[allow(non_snake_case)] // 測試名含公開診斷碼之字面
    fn table同名兩個回OPERATION_TARGET_AMBIGUOUS() {
        let tb1 = table_style("TB1", "", "6in");
        let tb1_other = table_style("TB1", "", "3in");
        let prelude = format!("{PARA_P1}{COL_CO1}{ROW_RO1}");
        let styles = cell_styles("", "");
        let lone = styled_table("T1", Some("TB1"), &plain_rows());

        let duplicated = cell_content(&format!("{prelude}{tb1}{tb1_other}"), &format!("{LEAD}{lone}"));
        let triple = cell_content(
            &format!("{prelude}{tb1}{tb1_other}{tb1}"),
            &format!("{LEAD}{lone}"),
        );
        // clone 臂也拒：兩個使用者仍在臂之決定**之前**擋掉。
        let cloned = cell_content(
            &format!("{prelude}{tb1}{tb1_other}"),
            &format!(
                "{LEAD}{lone}{}",
                styled_table("T2", Some("TB1"), &plain_rows())
            ),
        );
        for (label, content) in [
            ("兩個定義", &duplicated),
            ("三個定義", &triple),
            ("clone 臂", &cloned),
        ] {
            assert_eq!(
                code_on(
                    content,
                    &styles,
                    &set_table(vec![2], "TB1", TABLE_KEY, TABLE_VALUE)
                ),
                DUPLICATE_CODE,
                "{label}"
            );
        }

        // 綠側：唯一解析者仍受理——拒的是那個名字，不是這份文件。
        let unique = cell_content(&format!("{prelude}{tb1}"), &format!("{LEAD}{lone}"));
        assert_eq!(
            run_on(
                &unique,
                &styles,
                &set_table(vec![2], "TB1", TABLE_KEY, TABLE_VALUE)
            )
            .report
            .mode,
            "in-place"
        );
    }

    /// §2.6 第 11 列／§2.8 之第三、四個追加案：表格在 `table:table-cell` 內
    /// （母體 222 例、103 份，最大深度 2）與在 `draw:text-box` 內（485 例、
    /// 262 份）——路徑到得了即受理，**行為同頂層**。
    ///
    /// 本測試是本批位址最深者：`2/2/0/1`（儲存格內）與 `1/0/0/1`（文字方塊
    /// 內），皆四段，遠低於文法的 16 段上限（§1.2 第 21 列）。
    ///
    /// 紅案：把 `navigate_paragraph()` 的導航限制在 `office:text` 的直接子節點，
    /// 兩個巢狀案由 in-place 轉 `OPERATION_STYLE_TARGET_INVALID`。
    #[test]
    fn 表格在儲存格內與文字方塊內皆受理() {
        let automatic = format!(
            "{PARA_P1}{COL_CO1}{ROW_RO1}{}{}{}{}{}",
            cell_style("CE1", "#eeeeee"),
            graphic_style("GR1", "solid"),
            table_style("TBOUT", "", "6in"),
            table_style("TBIN", "", "4in"),
            table_style("TBBOX", "", "2in")
        );
        let cell_with_table = format!(
            r#"<table:table-cell table:style-name="CE1"><text:p>x</text:p>{}</table:table-cell>"#,
            styled_table("TIN", Some("TBIN"), &plain_rows())
        );
        let outer = styled_table(
            "TOUT",
            Some("TBOUT"),
            &format!(
                "{COLUMN}{COLUMN}{}",
                row(&format!("{cell_with_table}{}", cell(None, "")))
            ),
        );
        let boxed = text_box(&format!(
            "{BOX_TEXT}{}",
            styled_table("TBOXT", Some("TBBOX"), &plain_rows())
        ));
        let body = format!(
            "{}{}",
            lead_with(&frame(Some("GR1"), "", &boxed)),
            outer
        );
        let content = graphic_content(&automatic, &body);
        let styles = graphic_styles("", "");
        let (part, text_root) = parsed(&content);

        for (label, path, expected) in [
            ("頂層", vec![2usize], "TBOUT"),
            ("儲存格內", vec![2usize, 2, 0, 1], "TBIN"),
            ("文字方塊內", vec![1usize, 0, 0, 1], "TBBOX"),
        ] {
            let node = node_at(&part, text_root, &path);
            assert!(is_element(&part.xot, node, TABLE_NS, "table"), "{label}");
            assert_eq!(
                landing_family(&part.xot, node),
                Some(StyleFamily::Table),
                "{label}"
            );
            let outcome = run_on(
                &content,
                &styles,
                &set_table(path, expected, TABLE_KEY, TABLE_VALUE),
            );
            // 行為同頂層：單一使用者 ⇒ in-place、無新樣式。
            assert_eq!(outcome.report.mode, "in-place", "{label}");
            assert_eq!(outcome.report.cow_style_name, None, "{label}");
            assert!(
                changed_content(&outcome).contains(&format!(
                    concat!(
                        r#"<style:style style:name="{}" style:family="table">"#,
                        r#"<style:table-properties style:width="{}" table:align="margins"/>"#,
                        r#"</style:style>"#,
                    ),
                    expected,
                    match expected {
                        "TBOUT" => "6in",
                        "TBIN" => "4in",
                        _ => "2in",
                    }
                )),
                "{label}"
            );
        }
    }

    /// §2.3 第 2 點／§2.6 第 12 列：`P7OP<n>` 的配置器橫跨 content.xml 的
    /// `office:automatic-styles` 與 styles.xml 的 `office:styles`，且**不限
    /// family**；99 個全被佔用 ⇒ `OPERATION_STYLE_COW_EXHAUSTED`。
    /// `COW_LIMIT` 不動（本母體最壞情況超限 0／3,211，§1.2 第 6 列），故本列
    /// 亦為合成見證。
    ///
    /// 紅案：把 `style_name_taken()` 改成只查目標 family 或只查 content.xml，
    /// 耗盡案由拒轉成功（它會挑一個別人佔用的名字）。
    #[test]
    fn table之cow名稱配置跨part跨family() {
        let occupied_table: String = (1..50)
            .map(|index| table_style(&format!("{COW_PREFIX}{index}"), "", "1in"))
            .collect();
        let occupied_paragraphs: String = (50..99)
            .map(|index| paragraph_style(&format!("{COW_PREFIX}{index}"), "1in"))
            .collect();
        let automatic = format!(
            "{PARA_P1}{COL_CO1}{ROW_RO1}{}{occupied_table}{occupied_paragraphs}",
            table_style("TB1", "", "6in")
        );
        let shared = format!(
            "{LEAD}{}{}",
            styled_table("T1", Some("TB1"), &plain_rows()),
            styled_table("T2", Some("TB1"), &plain_rows())
        );
        let content = cell_content(&automatic, &shared);

        // 99 個全被佔用（其中一個在 styles.xml、且是別的 family）⇒ 耗盡。
        assert_eq!(
            code_on(
                &content,
                &cell_styles(&paragraph_style(&format!("{COW_PREFIX}99"), "1in"), ""),
                &set_table(vec![2], "TB1", TABLE_KEY, TABLE_VALUE)
            ),
            "OPERATION_STYLE_COW_EXHAUSTED"
        );

        // 放掉 styles.xml 那一個 ⇒ 配到 `P7OP99`。
        let outcome = run_on(
            &content,
            &cell_styles("", ""),
            &set_table(vec![2], "TB1", TABLE_KEY, TABLE_VALUE),
        );
        assert_eq!(outcome.report.mode, "copy-on-write");
        assert_eq!(
            outcome.report.cow_style_name.as_deref(),
            Some(format!("{COW_PREFIX}99").as_str())
        );
    }

    /// §2.1 第 6 點／§2.6 第 14 列：`reanchor_paragraph_style` 對 `table:table`
    /// 位址回 `OPERATION_STYLE_TARGET_INVALID`。
    ///
    /// **這是迴歸案，不是新程式**：`ADR-0094` 的圍欄判斷是「非
    /// `Some(StyleFamily::Paragraph)` 即拒」之**全稱形**，且位於讀
    /// `text:style-name` **之前**，故本 ADR 使共用導航器多受理一個元素時，
    /// `table:table` 位址自動被它接住（§3.1 之「不動」列）。
    ///
    /// 構造使見證有效：fixture 裡那個表格**帶** `text:style-name="P1"`，且請求
    /// 的 `expected_style_name` 正是 `P1`、目標樣式 `P2` 存在——沒有圍欄的話
    /// 這條請求會**成功**（mode `reanchor`），而不是回別的錯誤碼。
    ///
    /// **綠側**：同一份 fixture 上的 paragraph 位址仍受理，且
    /// `set_style_properties` 對同一個表格位址**仍然**受理——圍欄住的是
    /// reanchor 自己的臂，不是共用導航器。
    ///
    /// 紅案：把圍欄移到讀 `text:style-name` **之後**，本案由
    /// `OPERATION_STYLE_TARGET_INVALID` 轉成功。
    #[test]
    #[allow(non_snake_case)] // 測試名含公開診斷碼之字面
    fn reanchor對table位址回OPERATION_STYLE_TARGET_INVALID() {
        let automatic = format!(
            "{PARA_P1}{COL_CO1}{ROW_RO1}{}{}",
            paragraph_style("P2", "2in"),
            table_style("TB1", "", "6in")
        );
        let anchored_table = format!(
            r#"<table:table table:name="T1" table:style-name="TB1" text:style-name="P1">{}</table:table>"#,
            plain_rows()
        );
        let content = cell_content(&automatic, &format!("{LEAD}{anchored_table}"));
        let styles = cell_styles("", "");
        let reanchor = |path: Vec<usize>| StyleOperation::ReanchorParagraph {
            paragraph_path: path,
            expected_style_name: "P1".to_owned(),
            style_name: "P2".to_owned(),
        };

        assert_eq!(
            code_on(&content, &styles, &reanchor(vec![2])),
            "OPERATION_STYLE_TARGET_INVALID"
        );

        // 綠側一：paragraph 位址仍受理。
        let outcome = run_on(&content, &styles, &reanchor(vec![1]));
        assert_eq!(outcome.report.mode, "reanchor");
        let after = changed_content(&outcome);
        assert_eq!(after.matches(r#"text:style-name="P2""#).count(), 1);
        // 表格上那個 `text:style-name="P1"` 未被動到。
        assert_eq!(after.matches(r#"text:style-name="P1""#).count(), 1);

        // 綠側二：`set_style_properties` 對同一個表格位址仍受理。
        assert_eq!(
            run_on(
                &content,
                &styles,
                &set_table(vec![2], "TB1", TABLE_KEY, TABLE_VALUE)
            )
            .report
            .mode,
            "in-place"
        );
    }
}
