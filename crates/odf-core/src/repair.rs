//! ADR-0029：修復操作的 XML 層機制。
//!
//! 與 [`crate::operations`]／[`crate::style_operations`] 的差異只在**契約**，
//! 不在機制：修復操作額外宣告一個**可量測的度量**（`G-2`），並宣告它重寫
//! 哪些 part（`G-1` 據此把關）。度量由操作提供、由 engine 量測與比較——
//! 宣稱不出可量測改善的操作，不得成為修復操作。
//!
//! 本模組**不含**任何 production 修復操作。目前唯一的操作是 ADR-0029 §2.6.1
//! 允許的測試操作，其註冊與否由 `odf-tool` 的 `protocol-test-operation`
//! feature 決定。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use xot::{Node, Value, Xot};

use crate::diagnostic::{Diagnostic, PackageError, Result};
use crate::limits::{ExecutionControl, ResourceCondition, classify_resource_code};
use crate::projection::{DocumentProjection, project_text_document};
use crate::xml::preflight_xml;

const OFFICE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const STYLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:style:1.0";
const TABLE_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:table:1.0";
const TEXT_NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";

/// 度量方向。目前只有遞減；新增方向需於操作 ADR 論證。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MetricDirection {
    Decreasing,
}

impl MetricDirection {
    /// `G-2`：嚴格改善。相等即未改善（ADR-0029 §2.3：冪等重跑第二次必然失敗，
    /// 該碼是收斂迴圈的終止訊號，不是異常）。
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
    /// plan 階段亦量測（ADR-0029 §2.3 `R-10`：plan 預告 delta）。
    pub after: u64,
}

/// 修復操作。
///
/// `ExperimentalDropUnusedParagraphStyles` 為 ADR-0029 §2.6.1 的**測試操作**：
/// 只在 test build 註冊、不得出現在 production capabilities、不得作為能力證據。
/// 修復操作可作用的 automatic style family。
///
/// ADR-0033：圍欄由「投影是否實際計算該 family 的 computed style」決定——
/// `projection.rs` 的 `NODE_SPECS`（ADR-0035）對 `text:p`／`text:h` 記
/// `paragraph`、對 `text:span` 記 `text`。擴充本列舉需新 ADR：**投影涵蓋是
/// 本圍欄的必要而非充分條件**，表中另有 `table`／`table-cell`／`graphic`
/// 三個 family 不在此列舉內（ADR-0034 §2.7、§2.7.1 的待答清單）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StyleFamily {
    Paragraph,
    Text,
    /// ADR-0097：`table-cell`。`converge` 受理。**ADR-0098 §2.1／§2.5 (C)：`delete` 亦受理**——
    /// 三個 public 進入點仍皆經 `check_delete_preconditions()` 之同一 `match`（窮盡、三臂明文），
    /// 判定、掃描、前置與後置條件對本 family 零改動（ADR-0098 §2.2–§2.4）。
    TableCell,
}

impl StyleFamily {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Paragraph => "paragraph",
            Self::Text => "text",
            Self::TableCell => "table-cell",
        }
    }

    /// 承載該 family 引用的（元素 QName, 屬性 QName）對——**即投影實際讀取
    /// 樣式引用的載體**（`projection.rs` 的 `NODE_SPECS`）。ADR-0032 §2.4 第 7 款
    /// 以此定義「投影看得見的引用」。
    ///
    /// ADR-0097 §2.2：回傳值是 QName 的平坦序列，每相鄰兩項依序為同一載體的
    /// 元素與屬性；每一個呼叫點都必須以同一對的兩半判定，不得形成交叉乘積。
    /// 這是逐呼叫點成立的性質，不是一個計數。角色上有三個
    /// （`visible_users()`、第 7 款的可見引用判定、`Q-4`／`Q-5` 的可改寫位置
    /// 集合），**站點數不等於角色數**：本註解原寫「三個使用點」，而 ADR-0034
    /// 落稿當時（`148fd7c`）站點已是四個、2026-08-28 是五個。
    /// 站點清單以 `grep -n '\.carriers()' crates/odf-core/src/repair.rs` 導出，
    /// 或見 `probes/2026-08-28i-carriers-reachability/`。
    ///
    /// `table-cell` 的載體屬性是 `table:style-name`，故擴到該 family 必須
    /// **全部呼叫點**一併 `(namespace, local)` 化——見 ADR-0034 §2.7.1 第 4 項
    /// 及其 2026-08-28 補記，以及裁決 `AA-4`
    /// （`reviews/verdicts/_root/2026-08-28-fable-verdict-g2-precondition-disposition.md`）。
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
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum RepairOperation {
    /// ADR-0030／ADR-0033：刪除 `content.xml` 中未被引用的 automatic style。
    /// v2 起 family 由請求指定（`paragraph` 或 `text`）。
    DeleteUnusedAutomaticStyles { style_family: StyleFamily },
    /// ADR-0032：把重複 automatic style 群的使用者收斂到單一 canonical 樣式。
    /// **不刪除任何定義**（那是 `DeleteUnusedAutomaticStyles`）。
    ConvergeDuplicateAutomaticStyles { style_family: StyleFamily },
    /// ADR-0074：刪除 `styles.xml` 的 `office:styles` 直下、命中轉檔指紋**且**
    /// 全封裝零引用的具名樣式。第一個作用於**具名樣式**、也是第一個作用於
    /// **`styles.xml`** 的修復操作。
    DeleteUnusedConvertedNamedStyles,
    ExperimentalDropUnusedParagraphStyles {
        /// 測試用：額外重寫一個**未宣告**的 part，以行使 `G-1`。
        /// production 修復操作不得有此類參數。
        sabotage_part: Option<String>,
    },
    /// ADR-0079：把 `styles.xml` 的 `office:styles` 直下、命中轉檔指紋
    /// **且至少一處引用**的具名樣式改名，並改寫其全部引用。第四個 production
    /// 修復操作，也是第一個**動引用不動定義數**的操作（`delete` 系刪定義，
    /// 本操作只換名字）。
    ///
    /// 由 `experimental_rename_converted_named_styles` v0（`ADR-0029` §2.6.1 的
    /// `testBuildOnly` 原型）就地轉為 production；該原型的實跑紀錄見
    /// `probes/2026-08-29k-g7-prototype/`，依裁決 `AI-12`(a) **不得作為能力證據**。
    RenameConvertedNamedStyles,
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
            Self::RenameConvertedNamedStyles => {
                "rename_converted_named_styles"
            }
        }
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        match self {
            // ADR-0070 §4：`automatic_style_ledger()` 擴域使 `P-3` 對「同
            // `(family, name)` 鍵跨容器出現」的文件由偽陽性拒絕轉為受理
            // ⇒ **接受面擴張** ⇒ 升 v3。見證：跨容器未引用構造。
            // ADR-0075：family 判準改繫於 `office:body` 直接子節點 ⇒ decoy
            // `office:text` 的 spreadsheet 由受理轉拒 ⇒ **接受面收縮** ⇒ 升 v4。
            // ADR-0082 §2.3：分類表補成 part 對稱使投影閘門放行 39 份文件
            // ⇒ `REPAIR_POSTCONDITION_PROJECTION_FAILED` 轉為 `success`／
            // `REPAIR_METRIC_NOT_IMPROVED` ⇒ **接受面擴張** ⇒ 升 v5。
            // 見證：母體 3,211 份實測 39 筆翻動（兩個 family 各 39）。
            // ADR-0083 §2.4：分類表補至 172 列（§2.2 的 74 列 ＋ §2.3 的 12 列）
            // 使投影閘門再放行 328 份文件 ⇒ **接受面擴張** ⇒ 升 v6。
            // ADR-0089 §2.3：header 分類新增 `DEFLATE_LEVEL_HINT_NORMALIZATION`
            // 使一批先前於 commit 被 `PRESERVE_CONTAINER_UNCLASSIFIED_DIFF` 拒絕的
            // 來源轉為受理 ⇒ **接受面擴張** ⇒ 升 v7。
            // ADR-0090 §2.5：版本路由改依 odfvalidator（§2.1 R-1／R-2）使一類先前被
            // `SOURCE_DOCUMENT_INVALID` 拒絕的來源轉為受理 ⇒ **接受面擴張** ⇒ 升 v8。
            // ADR-0098 §2.5：受理 `table-cell` family ⇒ 接受面擴張 ⇒ 升 v9。
            Self::DeleteUnusedAutomaticStyles { .. } => 9,
            // ADR-0064 §3.4：指紋定義改變 ⇒ 升 v2。
            // ADR-0066 §3.4：第 9 款閘門使**已被接受的輸入**（`K3-MIXED`）
            // 轉為拒絕 ⇒ 升 v3。**這一處與
            // `schemas/operations/registry.json` 必須一致**——它是回應中
            // `operations[].operationVersion` 的來源，兩者分岔會讓
            // 「請求 v3、回應 v2」這種契約不一致悄悄出貨。
            // 由 `repair操作版本與registry一致` 釘住。
            // ADR-0068 §3.3：第 10 款。**接受面是否真的收縮未經 ADR-0067 §2.5
            // 的三件舉證**，依其 §2.5 末句「存疑即升版」升 v4——
            // 多升是有界行政成本，漏升是已出貨的契約缺陷。
            // ADR-0070 §3：`automatic_style_ledger()` 擴域使巢狀於第二個以後
            // 容器定義子樹內的載體（引用名在 rename map 內）由 `success` 轉拒
            // ⇒ **接受面收縮** ⇒ 升 v5。見證：封存量測的 `N1`／`N4`。
            // ADR-0075：同上 ⇒ 升 v6。
            // ADR-0082 §2.3：同上，且另有第二條機理——補入 content 側的 5 列
            // `KnownUnread` 使第 9 款閘門的域自 35 列增為 40 列（皆無 family
            // 標註故一律 fail-closed 計入）⇒ 閘門變嚴。母體實測翻動 39 筆
            // （兩個 family 各 39），全部出自投影放行那一側；閘門變嚴那一側
            // 在本語料上 0 筆，但其存在由 `gate_positions()` 的域直接可讀 ⇒ 升 v7。
            // ADR-0083 §2.4：同上兩條機理各再一次——投影閘門放行 328 份，
            // 第 9 款閘門的域自 40 列增為 63 列 ⇒ 升 v8。
            // ADR-0089 §2.3：同 `DeleteUnusedAutomaticStyles` 的 header 分類放寬
            // ⇒ 接受面擴張 ⇒ 升 v9。
            // ADR-0090 §2.5：同上的版本路由改依 odfvalidator ⇒ 接受面擴張 ⇒ 升 v10。
            // ADR-0091 §2.7：第 9 款閘門母域退出兩個位置 ⇒ 接受面擴張 ⇒ 升 v11。
            // ADR-0097 §2.5：受理 `table-cell` family ⇒ 接受面擴張 ⇒ 升 v12。
            Self::ConvergeDuplicateAutomaticStyles { .. } => 12,
            // ADR-0074：首版 v1。**與 `schemas/operations/registry.json` 必須一致**
            // （同 `ConvergeDuplicateAutomaticStyles` 的註記：那裡是回應中
            // `operations[].operationVersion` 的來源，兩者分岔會讓
            // 「請求 v1、回應 v0」這種契約不一致悄悄出貨）。
            // ADR-0074 §2.5（2026-08-27，依 ADR-0067 §2.2）：ADR-0076 把 XML part
            // 分類自 byte sniff 改為 manifest 宣告的 media type（規則 `R`）
            // ⇒ 語料成員改變 ⇒ **接受面改變** ⇒ 升 v2。構造見證：manifest 宣告為
            // `text/xml`、第一個 `<` 落在第 65 byte 的 part，其中住著唯一引用——
            // v1 看不到它而刪掉一個**確實被引用**的樣式，v2 看得到而不刪。
            // 留底於 `probes/2026-08-27-adr-0074-version-witness/`。
            // ADR-0089 §2.3：同上的 header 分類放寬 ⇒ 接受面擴張 ⇒ 升 v3。
            // ADR-0090 §2.5：同上的版本路由改依 odfvalidator ⇒ 接受面擴張 ⇒ 升 v4。
            Self::DeleteUnusedConvertedNamedStyles => 4,
            Self::ExperimentalDropUnusedParagraphStyles { .. } => 0,
            // ADR-0079 §2.6：首版 v1。**與 `schemas/operations/registry.json`
            // 必須一致**（同 `ConvergeDuplicateAutomaticStyles` 的註記）。
            // ADR-0083 §2.4：分類表補至 172 列使 `rewrite_renamed_part()` 的改寫域
            // 自 80 個三元組增為 126 ⇒ 同一份輸入、兩側請求逐 byte 相同、
            // `plan` 兩側皆 success，而**發布的 artifact bytes 相異**（補列前該引用
            // 留成懸空，補列後被改寫）⇒ 升 v2。見證：
            // `probes/2026-08-31f-adr-0083-directed-construction/rename-artifact-diff.json`。
            // ADR-0089 §2.3：同上的 header 分類放寬 ⇒ 接受面擴張 ⇒ 升 v3。
            // ADR-0090 §2.5：同上的版本路由改依 odfvalidator ⇒ 接受面擴張 ⇒ 升 v4。
            Self::RenameConvertedNamedStyles => 4,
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
        }
    }

    /// 本操作**宣告**重寫的 part 集合；`G-1` 對其餘 part 逐 byte 把關。
    #[must_use]
    pub fn declared_parts(&self) -> Vec<String> {
        match self {
            Self::DeleteUnusedAutomaticStyles { .. } => vec!["content.xml".to_owned()],
            Self::ConvergeDuplicateAutomaticStyles { .. } => vec!["content.xml".to_owned()],
            // ADR-0074：**唯一宣告 `styles.xml` 的操作**。`content.xml` 逐 byte
            // 未動由 `G-1` 把關——它是本操作特有的可錯之處，既有操作都只動
            // `content.xml`，故「宣告了哪個 part」在此首次成為會出錯的東西。
            Self::DeleteUnusedConvertedNamedStyles => vec!["styles.xml".to_owned()],
            Self::ExperimentalDropUnusedParagraphStyles { .. } => vec!["content.xml".to_owned()],
            // **第一個宣告兩個 part 的操作**：宣告在 `styles.xml`、引用在
            // `content.xml`，(a)(b) 與 (c) 因此分屬兩棵樹。
            Self::RenameConvertedNamedStyles => {
                vec!["styles.xml".to_owned(), "content.xml".to_owned()]
            }
        }
    }

    /// 本操作是否需要**全封裝**的引用語料（`content.xml`／`styles.xml` 之外的
    /// 每一個 well-formed XML entry）。
    ///
    /// ADR-0074 §2.3 把引用掃描域定為整個封裝；既有兩個操作只看 `content.xml`，
    /// 故此旗標存在是為了**不讓它們付這個代價**——收集全部 entry 對 10,000 個
    /// entry 的封裝不是免費的（`validation.rs::reference_scan_entries` 記過那個
    /// O(N²) 的坑）。
    #[must_use]
    pub const fn needs_reference_corpus(&self) -> bool {
        matches!(
            self,
            Self::DeleteUnusedConvertedNamedStyles
                | Self::RenameConvertedNamedStyles
        )
    }
}

/// 一次修復執行的結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairExecution {
    /// 實際重寫的 part（可能包含**未宣告**者——`G-1` 正是要抓這種）。
    pub rewritten: Vec<(String, Vec<u8>)>,
    pub declared_parts: Vec<String>,
    pub metric: RepairMetric,
    /// `ADR-0079` §2.5 後置條件 3：改名操作的（舊名 → 新名）對，以宣告站點鍵標識。
    ///
    /// **其餘操作恆為空。** owner 於 2026-08-29 課此條件時，本結構沒有承載它的位置
    /// ——檢核點二的實作即該缺口的關閉。
    pub renamed: Vec<RenamedStyle>,
}

/// 一次改名的紀錄。`site` 是 `ADR-0079` §2.1 的宣告站點鍵。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenamedStyle {
    pub site: String,
    pub old_name: String,
    pub new_name: String,
}

fn repair_error(code: &str) -> PackageError {
    PackageError::new(Diagnostic::error(code))
}

/// ADR-0027：`diagnostics[].cause` 要帶得出**具體邊界**。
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

/// `office:automatic-styles` 直下、family=paragraph、且無 `text:p`／`text:h`
/// 使用者的 `style:style` 節點。
fn unused_paragraph_styles(xot: &Xot, document: Node) -> Vec<Node> {
    let mut used: BTreeSet<&str> = BTreeSet::new();
    for node in xot.descendants(document) {
        if is_element(xot, node, TEXT_NAMESPACE, "p") || is_element(xot, node, TEXT_NAMESPACE, "h")
        {
            if let Some(name) = attribute(xot, node, TEXT_NAMESPACE, "style-name") {
                used.insert(name);
            }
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

/// ADR-0030 §2.2：保守引用掃描。
///
/// `content.xml` 中**任何元素的任何屬性**，其值**以空白切分後的任一 token**
/// 等於某樣式名，即視為對該樣式的引用（`style:style` 自身的 `style:name` 除外）。
///
/// token 化（§2.2.1）是為了清單型引用屬性——ODF 的 `styleNameRefs` 是
/// `rng:list`，`text:class-names="Standard P42"` 的整值不等於 `P42`。
/// token 化嚴格更保守：整值相等是單 token 的特例。
fn referenced_tokens<'a>(xot: &'a Xot, document: Node) -> BTreeSet<&'a str> {
    let mut referenced: BTreeSet<&str> = BTreeSet::new();
    for node in xot.descendants(document) {
        let is_style = is_element(xot, node, STYLE_NAMESPACE, "style");
        for (name, value) in xot.attributes(node).iter() {
            if is_style {
                let (local, namespace) = xot.name_ns_str(name);
                if local == "name" && namespace == STYLE_NAMESPACE {
                    continue; // 樣式自身的宣告，不是引用
                }
            }
            for token in value.split_whitespace() {
                referenced.insert(token);
            }
        }
    }
    referenced
}

/// ADR-0074 §2.2 的 `documentFamily: text` 圍欄，對**來源**核對。
///
/// `A4`（2026-08-26 覆核）：registry 釘的是 request 的常數，不是來源的性質。
/// 只信 request 等於讓呼叫端自行宣告受理面。判準與既有 `delete` 同式：
/// `content.xml` 內須有 `office:text`。
fn check_text_document_family(content_xml: &[u8], control: &ExecutionControl) -> Result<()> {
    let (xot, document) = parse(content_xml, control)?;
    check_text_body(&xot, document)
}

/// **ADR-0076 §2.3**：文件 family 的判準——**位置、基數、完整的 family 集合**。
///
/// 三條同時成立才受理：
/// 1. 根元素是 `office:document-content`；
/// 2. 其**直接子元素**中恰有一個 `office:body`；
/// 3. 該 body 的直接子元素中**恰有一個** family 元素，且為 `office:text`。
///
/// **三處站點共用本函式**（`check_text_document_family()`、
/// `check_delete_preconditions()`、`check_converge_preconditions()`）——手抄正是
/// 同一缺陷曾同時存在於三處的原因。
///
/// **前一版的三個錯，逐一記於此**（第四輪覆核，兩位並行各自查得，入帳方複驗成立）：
/// - 以 `descendants` 取 body ⇒ **外來根元素**與**巢狀於外來包裝層的 body** 皆放行。
///   前一版註解宣稱「document element 之下可能還有包裝層」——**該理由是起草方所編**；
///   repo 內 ODF 1.2／1.3／1.4 的 schema 皆為 `office:document-content` 直接引用
///   `office-body`。
/// - `FAMILIES` 只列四個，漏 `chart`／`image`／`database` ⇒
///   `<office:chart/><office:text/>` 被算成「恰有一個」而放行。
///   **清單不全使基數判定本身失效。**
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
    // (1) 根元素。`document` 是 document node，其唯一 element child 是根。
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

    // (2) 根的**直接**子元素中恰有一個 `office:body`。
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

    // (3) body 的直接子元素中恰有一個 family 元素，且為 `office:text`。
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
        ["text"] => Ok(()),
        [] => Err(repair_error_with_detail(
            "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED",
            "office:body has no document-family child",
        )),
        [only] => Err(repair_error_with_detail(
            "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED",
            format!("document family is office:{only}, not office:text"),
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

/// ADR-0074 §2.2：側邊欄可見的轉檔殘留指紋。
///
/// **只有三條。** 另外四條（`LFO<n>`／`TableCell<n>`／`TableRow<n>`／
/// `TableColumn<n>`）實測全數落在 `office:automatic-styles`，側邊欄不可見，
/// 不服務本操作的目標；它們屬 `G2`／`G3` 的領域，各需自己的 ADR。
fn matches_converted_fingerprint(name: &str) -> bool {
    name.starts_with("WW_")
        || name.starts_with("WW8Num")
        || name == "List_20_Paragraph"
}

/// `office:styles` 直下、命中指紋的具名樣式。
///
/// **元素域是 `style:style` 與 `text:list-style`**——兩者都在側邊欄可見
/// （後者在「清單樣式」頁）。實測該 corpus 的 `WW8Num` 兩種元素都有：
/// `style:style` 與 `text:list-style` 各佔一部分。
///
/// **只取直下子節點**，不遞迴：巢狀於某個定義子樹內的 `style:style` 不是
/// 側邊欄條目，刪它是另一件事。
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

/// ADR-0074 §2.3：保守引用掃描，跨**一份**已解析文件。
///
/// 沿用 ADR-0030 §2.2／§2.2.1 的規則——任何元素的任何屬性，其值以空白切分後
/// 的任一 token 即算引用——但排除集合改為**呼叫端指定的節點**，因為本操作的
/// 候選可能是 `text:list-style` 而非 `style:style`，原函式的排除條件
/// （`style:style` 自身的 `style:name`）涵蓋不到它們。
///
/// **刻意不採較窄的 local-name 規則**（屬性 local name 以 `style-name` 結尾）：
/// 那條規則的引用集合較小 ⇒ 可能漏算 ⇒ **刪到在用的樣式**。保守掃描至多少刪。
/// 兩者在該 corpus 上差 978 個名字（ADR-0074 §1.2 更正段）。
fn conservative_tokens(xot: &Xot, document: Node, exclude_declarations: &[Node]) -> BTreeSet<String> {
    let mut referenced: BTreeSet<String> = BTreeSet::new();
    for node in xot.descendants(document) {
        let excluded_node = exclude_declarations.contains(&node);
        for (name, value) in xot.attributes(node).iter() {
            if excluded_node {
                let (local, namespace) = xot.name_ns_str(name);
                if local == "name" && namespace == STYLE_NAMESPACE {
                    continue; // 候選自身的宣告，不是引用
                }
            }
            for token in value.split_whitespace() {
                referenced.insert(token.to_owned());
            }
        }
    }
    referenced
}

/// `D-3` 的 parse 臂：**資源／控制類原樣放行，其餘改標為 `REPAIR_XML_PART_UNREADABLE`**。
///
/// **裁決 `F-2`。** 舊版對 `parse()` 流出的**每一個**錯誤一律改標，於是：
///
/// - 深巢狀的 `XML_LIMIT_DEPTH` 在 `content.xml` 得 4／`resource`、
///   在宣告 XML 的 extra part 得 5／`operation`——`ADR-0055` §3.2.1 稱這種
///   跨階段不一致「任何讀者都無法辯護」，而它在此原樣重現；
/// - `preflight` **內部**那次 `control.check()` 的 `DEADLINE_EXCEEDED` 被蓋成
///   「the parser rejected it」——**那是假句**，parser 沒有拒絕文件，是預算耗盡；
///   同一份文件換個預算即改判，且 `CANCELLED` 的 `retryable: true` 會被翻成 `false`。
///   迴圈**頂端**那次 check 則一直是直通的——同一個旗標依時點得到不同公開碼。
///
/// 判斷用 `ADR-0055` §3.4 課的**單一公開謂詞**，不另寫第二份。
/// 直通時補上 part 名：`enforce_limit()` 寫死 `part("content.xml")`，
/// 對 extra part 而言那是錯的。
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

/// `D-4` 無宣稱臂的處置：**文件側失敗略過，機器條件直通**。
///
/// **抽成具名函式是為了能直餵**——比照 `ADR-0055` §8.1 的先例，
/// 也因為端到端構造需要「預算在**這一臂**的 parse 途中到期」，那是時間相依的
/// （`F-5` 2 已登錄該 flake 風險）。起草方一度以「預先取消的 control」寫端到端斷言，
/// 但那個構造**在更早的 `parse(content_xml)` 就失敗了**，把 `Err(_) => {}` 改回去
/// 它照樣綠——**驗到的是代理不是宣稱**。
///
/// 兩條臂，兩個理由（delta 輪覆核者 b 的 `B3`）：
///
/// 1. 碼屬**控制**類（取消／逾時）⇒ 原樣直通。判斷用 `ADR-0055` §3.4 課的單一公開謂詞，
///    **但只取其中兩個變體**——`XML_LIMIT_*` 這個 `Limit` 變體**刻意不直通**。
///    delta 輪覆核者 a 的 `B1` 指出：初版寫成「凡資源／控制類皆直通」，
///    於是一個**未宣告為 XML** 的 entry 只要巢狀夠深就會使整個操作失敗，
///    而巢狀深度是**文件的性質**，`D-4` 的條文對文件側失敗寫的是「讀不通即略過」。
///    取消與逾時不同——它們**不是關於文件內容的陳述**（`ADR-0055` §3.1 逐字如此），
///    吞掉它們才是把機器條件謊報成文件性質。
/// 2. 其餘 ⇒ 略過、不發診斷（`D-4` 不承載宣稱），**但先問 `control.check()`**。
///    第 1 條認碼**靠命名慣例**；覆核者實測，謂詞若認不出某個性質上是資源條件的碼，
///    這一臂會**靜默吞掉**它，語料短少一份，方向是**多刪**——
///    §2.2.2 原本把該殘餘的損害寫成「公開碼為假」，**對本臂而言那是假的**。
///    `control.check()` **與碼名無關**，故控制類那一半自此結構性關閉；
///    剩下的殘餘只有「不合命名慣例的新資源**上限**碼」，那是 `ADR-0055` 的面。
///
/// **關於「這兩條臂都是等價變異」的舊登錄——裁決 `G-1` 已推翻，勿再沿用。**
///
/// 舊登錄寫：selector 回傳後的 `serialize(..., control)?` 吃同一個 control，
/// 故兩條臂在結果上等價於沒有。**那個理由對本函式不相干、對 `S05`／`S11` 為假**
/// （`S11` 在後置條件路徑上沒有遮蔽者；`S05` 的遮蔽在**上游**）。
///
/// `U01`（第一臂關掉）**不是等價變異**：登錄簿的域是本 ADR **自課的驗收形式**
/// ——直餵抽出函式、決定性紅路徑——不是生產路徑可達性。§4 判準 1(b3) 對姊妹函式
/// `declared_xml_parse_failure` 已課該兩列，對本函式漏做；補上即殺，見
/// `adr0076_b3_無宣稱臂不得吞掉資源與控制類`。**能被自課形式殺掉的，
/// 是缺一條測試，不是等價變異。**
///
/// 現行等價登錄簿只剩 `S09`（刪無宣稱迴圈頂端的 `control.check()?`），
/// 其理由是**臂內**的：兩條出路都必然諮詢同一個 control——`parse` 失敗走本函式
/// 的兩臂，`parse` 成功則語料不短少。遮蔽事實在函式自身之內，
/// 通過 `G-1.1` 的入簿條件。
fn undeclared_part_failure(error: PackageError, control: &ExecutionControl) -> Result<()> {
    if matches!(
        classify_resource_code(error.diagnostic().code.as_str()),
        Some(ResourceCondition::Cancelled | ResourceCondition::DeadlineExceeded)
    ) {
        return Err(error);
    }
    control.check()
}

/// `D-3` 的 payload 臂：**bytes 根本沒拿到**。兩個變體的類別刻意不同（`F-2`）。
fn declared_xml_payload_failure(name: &str, reason: crate::package_update::UnreadableReason) -> PackageError {
    match reason {
        // 資源條件——與 `content.xml` 走 `read_part()` 時同碼同形狀。
        crate::package_update::UnreadableReason::ResourceLimit { actual, allowed } => PackageError::new(
            Diagnostic::error("LIMIT_ENTRY_SIZE_EXCEEDED")
                .part(name)
                .boundary("entryUncompressedBytes", actual, allowed),
        ),
        // 文件性質——損壞的壓縮流確實使這個 part 讀不了。
        crate::package_update::UnreadableReason::ReadFailed => repair_error_with_detail(
            "REPAIR_XML_PART_UNREADABLE",
            format!("{name}: declared an XML media type but unreadable (ReadFailed)"),
        ),
    }
}

/// 候選中全封裝零引用者。
///
/// 引用語料是 `styles.xml`（排除候選自身的宣告）＋ `content.xml` ＋ ADR-0074
/// §2.3 所課的**其餘每一個 well-formed XML entry**。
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

    // ---- `D-3`：**宣告為 XML 的 entry，讀通入語料，或使整個操作具名失敗。**
    //
    // **本迴圈就是那個二分**：兩個 `?` 臂與一個成功臂，**沒有靜默略過臂**。
    // ADR-0059 的域是 validation scanner，fail-open 的代價是漏報；
    // 本操作的域是刪除，fail-open 的代價是**誤刪**。方向必須相反。
    //
    // **裁決 `F-1` 撤回了「拒絕原因是有限枚舉」這個宣稱。** 它在四個站點寫成四份
    // 不同的清單，六次都不全——因為那份清單的成員由 `xml.rs` 擁有，不相干的工作即可
    // 增員，而任何對本處的有界檢查都不會因此變紅。它是鏡像，不是封閉物件。
    // 取而代之的宣稱是**逐實例 verbatim 承載**：底層原因識別子一律照登進 `detail`，
    // 這對 `xml.rs` 的未來成員自動成立。現行可達集合只作**資訊性引用**登錄一次
    // （`ADR-0055` §2.1 的 XML 格式群九碼），其過時不使本處任何宣稱為假。
    //
    // **裁決 `F-2`**：資源與控制類**不屬**文件側拒絕域——`XML_LIMIT_*`、單 entry
    // 上限、`DEADLINE_EXCEEDED`、`CANCELLED` 直通 `ADR-0055` 的既有處置。
    for (name, payload) in &extra.declared_xml {
        control.check()?;
        let bytes = payload
            .as_ref()
            .map_err(|reason| declared_xml_payload_failure(name, *reason))?;
        let (xot, document) =
            parse(bytes, control).map_err(|error| declared_xml_parse_failure(name, error))?;
        referenced.extend(conservative_tokens(&xot, document, &empty));
    }

    // ---- `D-4`：**未宣告為 XML 的 entry——無宣稱的機會臂。**
    //
    // 一律嘗試；讀通即納入（決定性，非 MAY），讀不通即略過、不發診斷。
    // **本臂不承載任何完整性宣稱**——宣稱的域是且僅是上面的 `declared_xml`。
    //
    // **加入只會更安全（單調性）**：本操作只刪「全封裝零引用」者，語料只增不減
    // ⇒ 零引用集合只縮不脹 ⇒ 多掃只會**少刪**。這是結構性論證，
    // 不隨 byte 構造空間變化——與被四輪打穿的那種判方在種類上不同。
    for bytes in &extra.undeclared {
        control.check()?;
        match parse(bytes, control) {
            Ok((xot, document)) => referenced.extend(conservative_tokens(&xot, document, &empty)),
            // **確認輪覆核者 a 的 `B3`**：舊版是 `if let Ok`，於是 `preflight` 內部
            // 那次 `control.check()` 的 `DEADLINE_EXCEEDED`／`CANCELLED` 也被吞掉。
            // 迴圈頂端那次只能在**下一輪**補救——中招的若是**最後一個** entry，
            // 就沒有下一輪，語料短少一份。**後果分路徑**（裁決 `G-2`）：
            // 執行路徑上由 `serialize(…, control)?` 以控制碼中止（有遮蔽）；
            // **後置條件路徑上沒有遮蔽**——那裡 control 是全新的、集合比較先於
            // `serialize`，於是以 `REPAIR_POSTCONDITION_FAILED`（引擎違約）浮出
            // **而真相是預算耗盡**。那正是 `F-2` 剛判為「假句」的同一種病。
            // 紅證據：`adr0076_g2_後置條件語料短少一份即具名失敗`。
            //
            // 資源／控制類**不是**「這個 part 讀不通」，是機器條件 ⇒ 原樣直通。
            // 文件側失敗仍照 `D-4` 略過、不發診斷——**本臂不承載任何宣稱**這件事不變。
            Err(error) => undeclared_part_failure(error, control)?,
        }
    }

    Ok(candidates
        .into_iter()
        .filter(|(_, name)| !referenced.contains(name))
        .collect())
}

/// ADR-0030 §2.3：使判定失效的構造一律 fail closed。
///
/// ADR-0097 §2.5 (C)：`delete` 的 family 圍欄在 core 層**只在此處**判定，三個接受
/// `RepairOperation` 之 public 進入點（`measure_repair_metric`／`execute_repair_operation`／
/// `verify_repair_postconditions`）皆先經本函式；`StyleFamily` 為 `converge` 共用之型別，
/// 新變體若未在此明文拒絕，`unreferenced_automatic_styles(family)` 對它碰巧可算即為
/// 靜默擴張。`match` 窮盡：再加變體時編譯器逼迫在此作決定。
fn check_delete_preconditions(xot: &Xot, document: Node, family: StyleFamily) -> Result<()> {
    // ADR-0098 §2.1／§2.5 (C)：`table-cell` 自此受理（v8 → v9）。`match` 維持窮盡、每一變體
    // 明文、不塌成 `_ =>`——再加變體時編譯器仍逼迫在此作決定；本臂之翻面即 ADR-0097 §2.5 (C)
    // 三個紅跑見證之翻面（`adr0098_delete對table_cell於{measure,execute,verify}進入點受理`）。
    match family {
        StyleFamily::Paragraph | StyleFamily::Text => {}
        StyleFamily::TableCell => {}
    }
    // 非 text family。**ADR-0075**：判準改繫於 `office:body` 的直接子節點，
    // 且與其餘兩處共用 `check_text_body()`——舊式「descendants 內任何位置」
    // 可被 spreadsheet 內的 decoy `office:text` 繞過。接受面收縮 ⇒ v3 → v4。
    check_text_body(xot, document)?;

    let automatic = xot
        .descendants(document)
        .find(|node| is_element(xot, *node, OFFICE_NAMESPACE, "automatic-styles"));

    // ADR-0063 §3.1：親鏈以 `(family, name)` 解析。收集每個名字底下所有候選的
    // **可用 family**——`style:family` 缺席或為空字串者一律記為 `None`
    // （「無可用 family」）。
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
                // 缺 style:name：無法判定，不猜測
                None => return Err(repair_error("REPAIR_STYLE_NAME_MISSING")),
            }
        }
    }

    for node in xot.descendants(document) {
        // 條件樣式可在執行期切換，靜態掃描不足以判定未使用
        if is_element(xot, node, STYLE_NAMESPACE, "map") {
            return Err(repair_error("REPAIR_CONDITIONAL_STYLE_UNSUPPORTED"));
        }
        // automatic → automatic 的繼承鏈（指向 common style 是常態，不在此列）
        if is_element(xot, node, STYLE_NAMESPACE, "style")
            && let Some(parent) = attribute(xot, node, STYLE_NAMESPACE, "parent-style-name")
            && let Some(candidates) = automatic_families.get(parent)
        {
            let child_family = usable_family(xot, node);
            // ADR-0063 §3.1 的**對稱**規則：只有在**兩側都有**可用 family
            // 且**不相同**時才放行。任一側無可用 family ⇒ 保守拒絕。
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

/// ADR-0063 §3.1：`style:family` **缺席**與 **`""`** 同列為「無可用 family」。
///
/// 這與 `projection.rs::StyleDb` 的 `unwrap_or_default()` 同側（兩者都做**查表**），
/// 與 ADR-0060 §3.1 的 identity ledger 不同側（那邊以 `Option<String>` 做**忠實登錄**）。
/// 目的不同，表示可以不同——見 ADR-0063 §3.1 末段。
fn usable_family<'a>(xot: &'a Xot, node: Node) -> Option<&'a str> {
    attribute(xot, node, STYLE_NAMESPACE, "family").filter(|family| !family.is_empty())
}

/// 未被引用的 automatic style 節點（依 ADR-0030 §2.2 保守掃描）。
///
/// 掃描本身 family-blind（依值比對 token）——對**刪除**而言誤判方向是
/// 「多留」，安全（ADR-0033 §2.4）。`family` 只決定**候選集合**。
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

/// 量測度量的當前值。唯讀。
///
/// **側別固定為 [`MetricSide::Source`]**（ADR-0066 §3.2.3、§5.1 單位 3）。
/// 本函式是 `lib.rs` 匯出的 public 入口，其語意是「量測**呼叫端交給我的**
/// 這份內容」——對它而言那份內容就是來源。引擎自己量測候選輸出時走
/// 私有的 [`measure_repair_metric_side`]，不經過這裡。
///
/// **這不是 public API 變更**：簽章與回傳型別一字未改，唯一的差異是
/// `converge` 現在多一道第 9 款前置條件，而那是本 ADR 對**所有**來源側
/// 求值刻意加上的（升 v3 的理由，§3.4）。若日後需要讓呼叫端量測**輸出側**，
/// 那才是 public API 變更，須另立 ADR。登錄於 ADR-0066 §6 第 18 項。
pub fn measure_repair_metric(
    operation: &RepairOperation,
    content_xml: &[u8],
    styles_xml: &[u8],
    extra: &crate::package_update::ExtraParts,
    control: &ExecutionControl,
) -> Result<u64> {
    measure_repair_metric_side(
        operation,
        content_xml,
        styles_xml,
        extra,
        control,
        MetricSide::Source,
    )
}

fn measure_repair_metric_side(
    operation: &RepairOperation,
    content_xml: &[u8],
    styles_xml: &[u8],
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
            // **`A4`（2026-08-26 覆核）**：registry 與 operation schema 都把
            // `documentFamily` 釘為 `text`，但本 variant 原先只解析 `styles.xml`，
            // **從不核對來源**。覆核者以一份 spreadsheet 送進 production request，
            // 得 `exit_code=0`／`status=success`，且輸出 media type 仍寫成 text。
            // 既有 `delete` 以 `check_delete_preconditions()` 做這件事；本操作
            // 不共用它（前置條件不同），故在此獨立核對。
            // **不能只信 request 的常數**——那是模型／呼叫端提供的。
            check_text_document_family(content_xml, control)?;
            // **度量是候選數，不是「未引用候選數」。**
            //
            // 第一版用後者，實測在真實文件上**不單調**：103 個候選、49 個未引用，
            // 刪掉那 49 個之後未引用數變成 **54**——被刪者當中有些正是其餘候選的
            // 唯一引用者，刪完反而製造更多孤兒。`repair` 的 `G-2` 要求嚴格改善，
            // 於是那個度量會讓每一次正確的刪除都被判為「未改善」。
            //
            // 候選數直接量病灶（側邊欄條目），且在本操作下嚴格遞減。
            let (xot, document) = parse(styles_xml, control)?;
            let _ = (content_xml, extra);
            Ok(converted_named_style_candidates(&xot, document).len() as u64)
        }
        RepairOperation::ExperimentalDropUnusedParagraphStyles { .. } => {
            let (xot, document) = parse(content_xml, control)?;
            Ok(unused_paragraph_styles(&xot, document).len() as u64)
        }
        RepairOperation::RenameConvertedNamedStyles => {
            // 度量名與計數對象與 `DeleteUnusedConvertedNamedStyles` **同一**
            // （`ADR-0074` §2.4 的「`office:styles` 直下命中指紋的具名樣式個數」）。
            check_text_document_family(content_xml, control)?;
            let (xot, document) = parse(styles_xml, control)?;
            let _ = extra;
            Ok(converted_named_style_candidates(&xot, document).len() as u64)
        }
    }
}

/// 執行修復操作。回傳實際重寫的 part、宣告的 part，以及前後度量。
///
/// **不**檢查 `G-1`／`G-2`——那是 package 層與 engine 的責任
/// （見 `crate::package_update`），本函式只負責產生候選輸出與量測。
pub fn execute_repair_operation(
    content_xml: &[u8],
    styles_xml: &[u8],
    extra: &crate::package_update::ExtraParts,
    operation: &RepairOperation,
    control: &ExecutionControl,
) -> Result<RepairExecution> {
    let before = measure_repair_metric_side(
        operation,
        content_xml,
        styles_xml,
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
            let doomed = unreferenced_converted_named_styles(
                &xot,
                document,
                content_xml,
                extra,
                control,
            )?;
            for (node, _) in doomed {
                xot.remove(node)
                    .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
            }
            let styles = serialize(&xot, document, control)?;
            let after = measure_repair_metric_side(
                operation,
                content_xml,
                &styles,
                extra,
                control,
                MetricSide::Rewritten,
            )?;
            Ok(RepairExecution {
                // **只重寫 `styles.xml`。** `content.xml` 不入此表即為
                // 「未宣告、未重寫」，`G-1` 對它逐 byte 把關。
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
            // 非 canonical 成員 → 其群的 canonical 名。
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
                            .map(|canonical| (node, canonical.clone(), attribute_namespace, attribute_local))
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

            // `P2′`：`styles.xml` 解析成功之後、任何其他事之前。needle 集是
            // **宣告側候選**（圍欄第 1、2 款），不查引用 ⇒ 無循環。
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
            // 後置條件 3：宣告站點鍵在改寫**之前**取，因為 (a) 會改掉 `style:name`。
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
                extra,
                control,
                MetricSide::Rewritten,
            )?;

            let mut rewritten = vec![("content.xml".to_owned(), content)];
            if let Some(part) = sabotage_part {
                // 測試路徑：重寫一個未宣告的 part，使 `G-1` 必須攔下。
                if part != "styles.xml" {
                    return Err(repair_error("REPAIR_SABOTAGE_PART_UNSUPPORTED"));
                }
                let (styles_xot, styles_document) = parse(styles_xml, control)?;
                let mut bytes = serialize(&styles_xot, styles_document, control)?;
                bytes.extend_from_slice(b"<!-- ADR-0029 G-1 sabotage -->");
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
    }
}

/// ADR-0029 §5 `M-c` 的擴充點（ADR-0030 `R-9`）：**逐操作**後置條件。
///
/// `G-1`／`G-2` 是 action 層的通用 gate；本函式是操作自己宣告
/// 「除了我宣告的變化以外什麼都不得改變」之處。plan 與 commit 皆行使
/// （ADR-0030 §4 gate 2）。
///
/// `control` 由呼叫端提供**專屬預算**（ADR-0030 §2.5.2）：後置條件是把關，
/// 逾時即 fail closed，不得有「無法判定」態——這與 §2.4 驗證判定的三態
/// 刻意不同。
pub fn verify_repair_postconditions(operation: &RepairOperation, original_content: &[u8], original_styles: &[u8], extra: &crate::package_update::ExtraParts, execution: &RepairExecution, control: &ExecutionControl) -> Result<()> {
    match operation {
        // ADR-0029 §2.6.1 的測試操作是行使 gate 的載具，本身不宣告後置條件。
        RepairOperation::ExperimentalDropUnusedParagraphStyles { .. } => Ok(()),
        RepairOperation::RenameConvertedNamedStyles => {
            verify_rename_postconditions(
                original_content,
                original_styles,
                extra,
                execution,
                control,
            )
        }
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
            // ADR-0097 §2.5 (C)：後置條件進入點亦經同一處 family 圍欄。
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
    }
}

/// ADR-0074 §2.4：本操作的後置條件。
///
/// 四條，逐條對應 ADR：
/// 1. **`content.xml` 未入重寫表**——`G-1` 只保證「重寫者不逸出宣告集合」，
///    它擋不住「宣告了 `content.xml` 卻沒改它」這種**宣告過寬**。本操作是第一個
///    宣告非 `content.xml` 的，故此處首次需要它。
/// 2. **被刪者恰為候選中零引用的集合**——不多不少，重算一次而非信任執行路徑。
/// 3. **輸出中該度量為 0**——刪完就該沒有了；非 0 表示刪除沒生效或重算不一致。
///
/// **不檢查度量改善**——那是 `G-2` 的工作；在此重複檢查會把「無事可做」
/// 誤報為引擎違約。
fn verify_converted_named_style_postconditions(
    original_content: &[u8],
    original_styles: &[u8],
    extra: &crate::package_update::ExtraParts,
    rewritten_styles: &[u8],
    execution: &RepairExecution,
    control: &ExecutionControl,
) -> Result<()> {
    // 1. `content.xml` 不得出現在重寫表內。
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

    // 2. 被刪者**恰為**來源上零引用的集合——重算，不信任執行路徑。
    //
    // **`A2`（2026-08-26 覆核）修正**：本處原以**空的** extra corpus 重算，
    // 並自稱所得是「上界」、只要求 `removed ⊆ expected_doomed`。**那個比較做得比
    // 它宣稱的少**——只在其他 part 被引用的名字仍落在該上界內，於是誤刪照樣通過。
    // 覆核者以 `settings.xml` 內的引用構造證實：偽造一個「像沒有 extra corpus 一樣」
    // 的執行路徑，舊 checker 回 `Ok(())`。
    //
    // 現在收到與 selector **相同且完整**的語料，故可以要求**相等**而非包含。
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
        let over: Vec<&str> = removed.difference(&expected_doomed).map(String::as_str).collect();
        let under: Vec<&str> = expected_doomed.difference(&removed).map(String::as_str).collect();
        return Err(repair_error_with_detail(
            "REPAIR_POSTCONDITION_FAILED",
            format!("removal set differs from the recomputed doomed set: extra={over:?} missing={under:?}"),
        ));
    }

    // **原條件 3（「輸出候選集合須為輸入的子集」）已移除**（第二輪 `A3`）。
    //
    // 覆核者指出「五條守衛各自單獨 mutation-verified」不成立，入帳方複驗屬實：
    // 單獨關掉條件 3，17 個測試全綠。追查原因——**它被下面的重建相等完全涵蓋**：
    // 輸出若多出一個候選，bytes 就與重建結果不同，重建臂必然開火。
    //
    // 一個**無法單獨開火**的守衛不是縱深防禦，是關於涵蓋率的假保證——
    // 本 repo 已多次記錄這個形態（「registry 記著一個沒人檢查的值，看起來像保證，
    // 實際不是」）。故移除，而非保留一個不可否證的檢查。

    // 4. **整樹重建相等**（`A3`，2026-08-26 覆核）。
    //
    // 條件 2／3 只比**候選名的集合**，於是「候選數確實下降」可以掩護任何**非候選**
    // 節點被改動——覆核者把輸出中的使用者樣式 `MyOwnStyle` 改名為
    // `UserStyleChanged`，舊 checker 仍回 `Ok(())`。`EXP-P7-031` 同樣看不見：
    // `H1` 只比候選名的 removal set、`H2` 明文排除整個 `styles.xml`、
    // `H5` 只要求具名樣式總數嚴格減少。
    //
    // 本條把輸出刻畫為**輸入之樹移除獲准節點後的 canonical serialization**：
    // 以同一個 `serialize()` 重建，逐 byte 比對。
    //
    // **保證的域是「正規化後的 XML 樹」，不是「原 input bytes 扣掉那段 bytes」**
    // （第二輪 `B1`）。覆核者以 namespace alias、單引號屬性、numeric character
    // reference、comment 與 PI 構成的合法 `styles.xml` 證實：誠實 executor 的輸出
    // 與「對原 bytes 只切掉候選 tag」**不相等**，而本臂仍回 `Ok(())`。
    // 它不會誤拒誠實 executor（executor 與重建共用同一 parser／serializer），
    // 但**通過本臂不蘊含原 bytes 層級的保留**。
    //
    // 該區別 ADR-0062 §3.1 早有明文登錄；本臂初版寫「形式同 `Q-6`」時沒把它帶過來。
    // 若真要 byte 層級的保留，須用來源 byte span 或另一個 byte-level comparator，
    // **不可用共用 serializer 代表**。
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

    // 4. 度量必須真的降到 0。
    // **本函式刻意不檢查「度量有無改善」。**
    //
    // 那是 `G-2` 的工作，engine 於本函式之後行使，且對「無事可做」回
    // `REPAIR_METRIC_NOT_IMPROVED`——依 ADR-0029 §2.3 `R-10`，那是**終止訊號
    // 不是異常**。第一版在此加了「至少刪一個」的斷言，於是把 `removed=0`
    // 的文件變成 `REPAIR_POSTCONDITION_FAILED`（引擎違約），實測 3/3 份文件
    // 被誤判——**把「這份文件很乾淨」講成「工具壞了」**。
    //
    // **單趟不保證把度量降到 0，這是刻意的**：§2.2 的圍欄以**來源**上的零引用
    // 判定，刪除會使原本被「將死者」引用的候選轉為孤兒（實測 103 候選、49 未引用、
    // 刪後未引用數 54）。連鎖清除超出已獲採的圍欄，屬 v2。殘餘由再呼叫一次收斂。
    Ok(())
}

/// ADR-0065 §3.1（`P-5`）：被刪除的樣式在**輸出**中不得有任何 schema 分類的引用。
///
/// 與 selector（`referenced_tokens()`）的關係逐項寫在 ADR-0065 §2.4：
/// **述詞共用**（空白切分——ODF `styleNameRefs` 的 `rng:list` 型別），
/// **載體枚舉、程式路徑、作用的樹、問的問題都不共用**。
///
/// 零偽陽性由 §2.4.1 的結構論證保證：selector 的納入條件是
/// `!referenced_tokens(輸入).contains(name)` 且該掃描 **family-blind**，
/// 故 `deleted ∩ R(輸入) = ∅`；而 `S_content(輸出) ⊆ R(輸出) ⊆ R(輸入)`。
///
/// 掃三類（不含 `NotAReference`）為何足夠，見 §2.4.2 的**聯合覆蓋定理**。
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
        if seen % 4096 == 0 {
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
                    // ADR-0027：`cause` 要帶得出具體邊界。
                    return Ok(Some(format!(
                        "{token}@{element_namespace}:{element_local}@{namespace}:{local}"
                    )));
                }
            }
        }
    }
    Ok(None)
}

/// 指定 family、名為 `name` 的 automatic style 定義。
///
/// ADR-0065 §3.2.1：**恰有一個**才回 `Some`；不存在或不唯一皆回 `None`
/// ——`repair` 的接受面容許同名重複定義（ADR-0060 的帳本正是 multiset），
/// 而那使「`X` 的定義」不唯一。
fn unique_definition(xot: &Xot, document: Node, family: StyleFamily, name: &str) -> Option<Node> {
    let mut found = None;
    for (candidate, node) in automatic_styles_of(xot, document, family) {
        if candidate != name {
            continue;
        }
        if found.is_some() {
            return None; // 不唯一
        }
        found = Some(node);
    }
    found
}

/// ADR-0065 §3.2（`Q-7`）：新舊定義在**除根 `style:name` 外**的觀察面上是否相等。
///
/// **不經 `canonical_subtree()` 的字串**——直接以 `node_equal()` 走樹
/// （ADR-0065 §2.5 所稱的「不共用計算方式」）。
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

/// ADR-0064 §3.1／§3.2：規範化序列化——**單射**，且觀察面涵蓋**全部節點型別**。
///
/// wire grammar（§3.2）：
///
/// ```text
/// node     ::= 'E' element | 'T' lenstr | 'C' lenstr
///            | 'P' lenstr lenstr lenstr | 'D' count node*
///            | 'A' | 'N'                      ; 樹的子節點永不為此二者（見下方測試）
/// element  ::= lenstr lenstr                  ; namespace, local（expanded name）
///              count attr*                    ; 屬性，依 (namespace, local) 排序
///              count nsdecl*                  ; 命名空間宣告，依 (prefix, uri) 排序
///              count node*                    ; 子節點，文件順序
/// attr     ::= lenstr lenstr lenstr
/// nsdecl   ::= lenstr lenstr
/// lenstr   ::= DIGIT+ ':' <恰好該 byte 數的內容>
/// count    ::= DIGIT+ ':'
/// ```
///
/// **單射**：長度欄位是十進位數字（不含 `:`），故「讀到第一個 `:`」唯一決定其範圍；
/// 讀出長度後**恰好**取該 byte 數作內容，內容含任何 byte 皆不歧義；型別標籤是單一
/// byte 且取值互斥；`count` 使序列長度在讀元素**之前**即已知。故編碼**自定界**，
/// 一個 byte 串至多解碼出一個結構 ⇒ `encode(a) == encode(b)` 蘊含 `a`、`b` 在本
/// 觀察面上相同（ADR-0064 §3.2）。
///
/// **這取代了舊編碼**——舊編碼以 `\u{1f}`／`|()` 分隔且不逃逸，在**合法** XML 上
/// 可碰撞（ADR-0064 §1.1 有已複驗的構造）。
fn canonical_subtree(xot: &Xot, node: Node, drop_root_style_name: bool) -> String {
    let mut out = String::new();
    encode_node(xot, node, drop_root_style_name, &mut out);
    out
}

fn push_lenstr(out: &mut String, value: &str) {
    // 長度以 **byte** 計，與 `value` 的 UTF-8 表示一致。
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
            // 排序鍵是 **tuple**，不是 `format!("{ns}:{local}")` 串接——
            // 串接鍵正是 ADR-0064 §1.1 碰撞的形狀之一。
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
                // `style:name` 只在**根節點**移除（ADR-0064 §3.1）。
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
            // target 是 `NameId`——**必須比字串**（ADR-0062 §2.4）。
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
        // `children()` 永不產生 attribute／namespace 節點——由
        // `adr0064_子節點永不為屬性或命名空間節點` 釘住。§3.2 的單射宣稱
        // 因此以**樹的子節點**為域。
        Value::Attribute(_) => out.push('A'),
        Value::Namespace(_) => out.push('N'),
    }
}

/// `P-3` 比較保留下來的樣式元素是否逐一未變（**保留 `style:name`**）。
fn canonical_style(xot: &Xot, node: Node) -> String {
    canonical_subtree(xot, node, false)
}

/// ADR-0032 §2.2 指紋：規範化序列化，**移除根節點的 `style:name`**。
fn style_fingerprint(xot: &Xot, node: Node) -> String {
    canonical_subtree(xot, node, true)
}

/// ADR-0032 §2.2：一個完全重複群。
#[derive(Debug, Clone)]
struct DuplicateGroup {
    /// canonical 成員名。ADR-0032 §2.3 的字面是「**群內**樣式名以 byte 序最小者」，
    /// 實作取的是 **`with_users` 子集**的最小者——群的 byte 序最小成員是孤兒時
    /// 兩者分岐。無安全後果（兩候選在指紋上等價、決定性保持、且避免使孤兒復活
    /// 妨礙 ADR-0032 §2.9 的管線），但屬字面落差，登錄於 ADR-0064 §6 第 6 項。
    canonical: String,
    /// 有使用者的非 canonical 成員。
    non_canonical: BTreeSet<String>,
    /// 群內全部成員（含孤兒；前置條件檢查用）。
    members: BTreeSet<String>,
}

/// 指定 family 的 automatic style 節點（`office:automatic-styles` 直下）。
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

/// 投影看得見的引用：`family` 的載體元素／屬性 QName 對。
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
        if let Some(name) = name {
            *users.entry(name.to_owned()).or_default() += 1;
        }
    }
    users
}

/// ADR-0066 §2.0：目標 family 中**指紋相同**的成員集合——**桶**。
///
/// 只回成員數 ≥ 2 者：ADR-0032 §2.2 的**群**與 ADR-0066 §3.2 的**第 9 款閘門**
/// 兩者的成員數門檻都是 ≥ 2，單成員桶對兩者皆無作用。
///
/// ADR-0066 §5.1 單位 1 的**純重構**：建桶迴圈原本內嵌於
/// [`duplicate_groups`]，第 9 款需要**同一個**桶集合。抽出使兩者不可能各自
/// 建桶而悄悄分岔；也使 `style_fingerprint()`（本操作最貴的一步）
/// 在一次前置檢查中只跑一輪。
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

/// 一次建桶的全部產物：**非群桶**、以及由桶導出的群。
///
/// ADR-0066 §3.2.5：前置檢查只建一次桶、只數一次使用者。
///
/// **為什麼分成 `non_group_buckets` 與 `groups` 而不是「全部桶 ＋ users」**：
/// 第 9 款的條件一（載體整值使用者 ≥ 1 的成員數 < 2）與
/// [`group_of_bucket`] 的排除條件是**同一個述詞**——ADR-0066 §2.6 的封閉定理
/// 逐字依賴這件事。若閘門自己再數一次使用者，那個述詞就有了**兩份實作**，
/// 定理便從結構性質退化成「兩處碰巧一致」。這裡改為：
/// **一個桶要嘛成群、要嘛落入 `non_group_buckets`**，閘門只看後者，
/// 條件一因此不需要（也無法）被重算。
struct ConvergeCandidates {
    /// 成員數 ≥ 2、但**未**通過 ADR-0032 §2.2 納入條件的桶
    /// ——即條件一（`with_users.len() < 2`）成立者，**恰為**閘門的域。
    non_group_buckets: Vec<BTreeSet<String>>,
    /// 通過 ADR-0032 §2.2 納入條件的桶。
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

/// §2.2 的納入條件：成員數 ≥ 2（由 [`fingerprint_buckets`] 保證），
/// 且至少 2 個成員各有 ≥ 1 個使用者。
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
    // §2.3：canonical 為 byte 序最小者。`BTreeSet` 即 byte 序。
    let mut iter = with_users.iter();
    let canonical = iter.next().expect("非空").clone();
    Some(DuplicateGroup {
        non_canonical: iter.cloned().collect(),
        canonical,
        members: members.clone(),
    })
}

/// §2.2 的納入條件：成員數 ≥ 2，且至少 2 個成員各有 ≥ 1 個使用者。
fn duplicate_groups(xot: &Xot, document: Node, family: StyleFamily) -> Vec<DuplicateGroup> {
    converge_candidates(xot, document, family).groups
}

/// 本次前置條件求值的**側別**（ADR-0066 §3.2.3）。
///
/// `measure_repair_metric()` 會被**來源**與**改寫後**內容各呼叫一次以取得
/// `before`／`after`；加進 `check_converge_preconditions()` 的前置條件因此會
/// 自動被套到引擎自己的產出上。第 9 款**只在來源側行使**，故必須有一個顯式
/// 參數把兩次呼叫分開。
///
/// **為什麼不是「把閘門移到獨立呼叫點」**：那會破壞款序
/// （ADR-0066 §4 正向第 4 項），使 `error.message` 在第 3 款與第 9 款之間翻動；
/// 見證 `R12-ORDER`（第四輪覆核實測）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetricSide {
    /// 呼叫端交付的內容——第 9 款在此行使。
    Source,
    /// 本引擎剛產生的候選輸出——第 9 款**不**行使。
    Rewritten,
}

/// ADR-0032 §2.4 的 fail-closed 前置條件，加上 ADR-0066 §3.2 的第 9 款。
///
/// 第 6 款（跨 part 使用者）**結構上恆假**，故不實作為執行期檢查：
/// 依 ADR-0030 §2.3.2，`content.xml` 的 automatic style 其 scope 即該 part，
/// `styles.xml` 無法引用它們。詳見 ADR-0032 §2.4.6。
///
/// **款序**（ADR-0066 §4 正向第 4 項）：ADR-0050 文件 family → 第 5／8 款 →
/// **第 9 款** → 第 3／4 款 → 第 7 款。第 9 款必須置於 `in_group.is_empty()`
/// 早退**之前**——它要攔的正是「一個群都沒有」的那些輸入。
///
/// **單遍**（ADR-0066 §3.2.5）：第 7 款與第 9 款需要的量在**同一輪**
/// `descendants()` 走訪中算出。逐桶重掃是 |候選桶| × |文件| × |表| 的三重迴圈，
/// 在 1,514 個 paragraph 樣式的真實文件上由 10.40 秒變成 95.89 秒
/// `RESOURCE_DEADLINE_EXCEEDED`（ADR-0066 §1.3）。
fn check_converge_preconditions(
    xot: &Xot,
    document: Node,
    family: StyleFamily,
    candidates: &ConvergeCandidates,
    side: MetricSide,
) -> Result<()> {
    // ADR-0050 §3.1：document family 前置，與 `check_delete_preconditions` 同形。
    // 少了這一項時，非 text 文件會走完前置、跑到後置條件才因投影拒絕 family
    // 而失敗，得到 `REPAIR_POSTCONDITION_PROJECTION_FAILED`——同一個事實在兩個
    // 操作上走兩條路。
    // **ADR-0075**：與其餘兩處共用 `check_text_body()`。接受面收縮 ⇒ v5 → v6。
    check_text_body(xot, document)?;

    // 第 5 款：缺 style:name（全文件，與 ADR-0030 同）。
    // 第 8 款：跨 family 名稱碰撞。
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
            if let Some(fam) = attribute(xot, child, STYLE_NAMESPACE, "family") {
                name_families.entry(name).or_default().insert(fam);
            }
        }
    }
    if name_families.values().any(|families| families.len() > 1) {
        return Err(repair_error("REPAIR_STYLE_NAME_FAMILY_COLLISION"));
    }

    let in_group: BTreeSet<&str> = candidates
        .groups
        .iter()
        .flat_map(|group| group.members.iter().map(String::as_str))
        .collect();

    // 第 10 款（ADR-0068 §3.1）：目標 family 內**同名多份定義**，
    // 且該名是某群的**改寫對之名**（`canonical` 或 `non_canonical`）⇒ 拒。
    //
    // **述詞為何綁「改寫參與」而不是「有重複」／「∈ 任一指紋桶」／「∈ 群
    // `members`」**：後三者都會把今天 `success` 的輸入轉為拒絕
    // ——見證 `D9`（歧義名只在非群桶內）與 `D10`（歧義名是群的孤兒成員），
    // 兩者今天在 protocol 邊界 plan＋commit 皆 `success`（ADR-0068 §2.5）。
    // 綁改寫參與是唯一與今天逐格一致的措辭。
    //
    // **只在來源側行使**：`Q-3` 保證本操作不動定義，故改寫後側的多重性與來源側
    // 逐項相同；在 `Rewritten` 側再查一次只會把引擎自己的合法產出擋下
    // （與第 9 款同理，ADR-0066 §3.2.3）。
    //
    // **視野必須與 `automatic_styles_of()` 一致**（`office:automatic-styles` 的
    // 直接子節點 ＋ 目標 family）——與 `Q-7` 的 `unique_definition()` 同一視野。
    // 視野不一致即分母不一致（ADR-0068 §3.1）。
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

    // ADR-0066 §3.2：**單遍**走訪，同時算出第 7 款與第 9 款需要的量。
    //
    // 第 9 款只在來源側行使（§3.2.3），且桶集合為空時不可能觸發；
    // 第 7 款只在有群時有作用。兩者皆不需要時整輪走訪都省掉——這使
    // 「沒有重複候選」的文件成本與本 ADR 之前相同。
    let need_gate = side == MetricSide::Source && !candidates.non_group_buckets.is_empty();
    let need_clause_7 = !in_group.is_empty();

    let mut gate_hits: BTreeSet<&str> = BTreeSet::new();
    let mut outside_projection = false;
    if need_gate || need_clause_7 {
        // 第 9 款的位置表：content 側 `NodeRef ∪ Chain ∪ KnownUnread`
        // 中**可指涉本 family** 者（§3.2.4），附各自的值形狀（§3.2.1）。
        let gate_lookup: BTreeMap<((&str, &str), (&str, &str)), bool> = if need_gate {
            crate::projection::gate_positions(family.as_str())
                .into_iter()
                .map(|(element, attribute, is_list)| ((element, attribute), is_list))
                .collect()
        } else {
            BTreeMap::new()
        };
        // 閘門只關心**非群桶成員**是否被命中；其餘名稱不必記。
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

                // --- 第 9 款：分類位置的命中 ---
                if need_gate
                    && let Some(element) = element
                    && let Some(is_list) = gate_lookup.get(&(element, (namespace, local)))
                {
                    if *is_list {
                        // `styleNameRefs` 型（`rng:list` of `NCName`）⇒ 切 token。
                        for token in value.split_whitespace() {
                            if let Some(member) = bucket_members.get(token) {
                                gate_hits.insert(member);
                            }
                        }
                    } else if let Some(member) = bucket_members.get(value.as_str()) {
                        // 其餘一切（含無 OASIS 型別的 `loext:*`）⇒ **只比整值**。
                        gate_hits.insert(member);
                    }
                }

                // --- 第 7 款：群內成員被**投影讀不到的屬性**引用即拒（§2.4.3）---
                // 行為與 ADR-0032 逐字相同；只是把 `contains` 由配置 `String`
                // 改為借用比較，並在同一輪走訪中求值。
                if !need_clause_7 || outside_projection {
                    continue;
                }
                if is_style && local == "name" && namespace == STYLE_NAMESPACE {
                    continue; // 樣式自身的宣告
                }
                let is_visible_carrier = family.carriers().chunks_exact(2).any(|carrier| {
                    element == Some(carrier[0]) && (namespace, local) == carrier[1]
                });
                if is_visible_carrier {
                    continue; // 投影讀得到的引用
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

    // 第 9 款（ADR-0066 §3.2）：**桶**的載體整值使用者 < 2，
    // 但被「可指涉本 family 的分類位置」引用的成員 ≥ 2 ⇒ 拒絕整個操作。
    //
    // 條件一**不在這裡求值**：`non_group_buckets` 的定義就是它
    // （[`converge_candidates`] 由 [`group_of_bucket`] 的回傳分流），
    // 故「閘門只可能在非群桶上觸發」是構造事實而非兩處程式碼碰巧一致
    // ——ADR-0066 §2.6 的封閉定理逐字依賴這一點。
    if need_gate {
        for members in &candidates.non_group_buckets {
            let referenced = members
                .iter()
                .filter(|name| gate_hits.contains(name.as_str()))
                .count();
            if referenced >= 2 {
                // 與第 7 款同一能力邊界（ADR-0051 §2.3）⇒ 同一個公開碼。
                // 兩款對呼叫端**逐欄不可分辨**——ADR-0066 §3.3 明文接受。
                return Err(repair_error("REPAIR_REFERENCE_OUTSIDE_PROJECTION"));
            }
        }
    }

    if in_group.is_empty() {
        return Ok(());
    }

    // 第 3／4 款：**窄化到群內成員**（§2.4.2 自證：本操作不動定義）。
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

/// §2.5 度量：指向非 canonical 成員的可見引用總數。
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

/// automatic style 定義的**身分**：`(style:family, style:name)`。
///
/// ADR-0060 §3.1：`None` ＝ 缺 `style:family`，`Some("")` ＝ `style:family=""`
/// ——兩者在 ADR-0029 的接受面內都可達且相異。**這個區分只買表示忠實**；
/// 辨識力來自 [`StyleLedger`] 的**重數**與 canonical 值。
type StyleIdentity = (Option<String>, String);

/// automatic style 定義的帳本：**保留重數**的排序 multiset。
///
/// ADR-0060 §1.2：以 `style:name` 單獨作鍵的 map 是一個**有損投影**，
/// 只在「登錄域內每個定義都有 name 且 name 全域唯一」時非失真。
/// 後者不是 `delete` 的接受面所保證的（跨 family 同名**合法**），
/// 故合法輸入即可使兩個定義互相覆蓋，使 `P-3` 算錯。
///
/// **不得摺回 map**：即使保留 [`StyleIdentity`] 的 `Option`，摺掉重數就摺掉了
/// 辨識力（ADR-0060 §3.1 的明文聲明）。
type StyleLedger = Vec<(StyleIdentity, String)>;

/// 登錄域：文件樹內**全部** `office:automatic-styles` 容器的**直接子** `style:style`。
///
/// ADR-0070 §2：容器域由「文件序第一個容器」擴為「全部容器」；容器**直接子節點**
/// 的收錄規則不變。擴域的理由是同一個函式服務兩個呼叫點——`converge` 的 `Q-3`
/// 與 `delete` 的 `P-3`——而第一容器視野在兩處各自產生一個具名缺陷：
/// `converge` 靜默改動第二個以後容器內的定義（ADR-0070 §1.1），
/// `delete` 的 `P-3` 對「同鍵跨容器出現」的文件偽陽性拒絕（同 §1.2）。
///
/// **保證域的措辭上限**（ADR-0070 §2.1，不得寬於此）：本函式錨定的防護
/// 只對上開登錄域內的定義成立。位於該域之外的定義子樹（`office:styles`、
/// `office:master-styles`、任何 `office:*` 容器之外）**不在保證內**——
/// 該未防護類與容器枚舉正交，登錄於 ADR-0070 §6.1，處置歸 ADR-0072。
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
    // 排序使相等比較成為 multiset 相等，且與文件順序無關（ADR-0060 §1.4 的 `T2`）。
    ledger.sort();
    ledger
}

/// `before` 相對 `after` 的 multiset 差——即 `before` 有而 `after` 沒有的條目，
/// **保留重數**。
///
/// 兩者都已排序，故雙指標一次線性掃描即可。**兩個指標都要能單獨前進**：
/// 只在相等時前進 `after` 會把「`after` 排在前面的其他條目」誤判為不匹配。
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

/// ADR-0030 §2.5.1 交叉檢查的比較量（ADR-0060 §3.1.1）：
/// **完全消失的 distinct `(family, name)` 鍵數**。
///
/// `StyleDb.auto_content` 是 `BTreeMap<(family, name), _>`、後寫覆蓋，
/// 故 `stats.autoContentStyles` 計的是 **distinct key 數**。拿 multiset 的
/// entry 數去對它，會把「同鍵重複的未引用定義被正確全刪」翻成偽陽性。
fn vanished_key_count(before: &StyleLedger, after: &StyleLedger) -> usize {
    let survivors: BTreeSet<&StyleIdentity> = after.iter().map(|(key, _)| key).collect();
    before
        .iter()
        .map(|(key, _)| key)
        .filter(|key| !survivors.contains(*key))
        .collect::<BTreeSet<_>>()
        .len()
}

/// **來源側**投影：失敗表示來源有投影不支援的構造——**能力邊界**。
///
/// ADR-0034 §2.7.1 第 5 項當初以 `cause` 帶出被吞掉的投影碼，理由是
/// 呼叫端須能區分「你的文件用了未實作的繼承來源／未分類的引用」與「引擎壞了」。
/// **該理由已由 ADR-0051 §3.5 清償**：`REPAIR_PRECONDITION_UNSUPPORTED`（宣告拒絕）／
/// `REPAIR_PRESERVATION_VIOLATION`（引擎違約）／`TOOL_INTERNAL_FAILURE`（引擎壞了）
/// 三個**公開碼**已把該區分說完，「哪個構造」改由逐 cause 靜態 `error.message` 承載。
/// core 層仍保留 code 與 detail（ADR-0051 §3.8 第 7 項），只是不再上浮到協定面。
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

/// **輸出側**投影：失敗表示**引擎自己產出的文件**投影不了——**缺陷**，不是能力邊界。
///
/// ADR-0051 §3.3：兩側原本共用同一個包裝，產生**逐字相同**的 cause，
/// 使「來源含有…」的具體訊息會在輸出側失敗時被發出——**那是一句關於來源的假話**。
/// 側別以獨立核心碼分開後，輸出側落到 §3.2 的 fallback（與 γ 同處置）。
/// 該碼**不登錄於 `spec/`、不上浮到協定面**，只決定選哪一條訊息。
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

/// ADR-0051 §3.3：**側別選擇只在這一處**。
///
/// 兩個 `verify_*_postconditions` 都經由本函式取得 before／after 投影，
/// 使「哪一側用哪個包裝」成為單一決策點——否則每加一個修復操作就多一次
/// 寫錯的機會，而寫錯的後果是輸出側缺陷戴著來源側的 cause（§3.3）。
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

/// ADR-0055 §3.1：**控制／資源類核心碼原樣回傳，不套包裝。**
///
/// 重映後的碼以 `REPAIR_` 起首，會被 `repair_failure()` 的收攏臂接走而變成
/// `REPAIR_PRECONDITION_UNSUPPORTED`（`operation`／exit 5）。取消與逾時
/// **不是關於文件內容的任何陳述**，`XML_LIMIT_*` 在 `spec/06` §5 的凍結詞彙裡
/// 已被分類為資源條件（ADR-0027）——三者的真碼都是 `RESOURCE_*` 且都已登錄。
///
/// **兩側同樣處置**：ADR-0051 §3.3 的側別分離是為了讓「來源含有…」不出現在
/// 輸出側失敗上；資源邊界兩側都不是關於來源的陳述，側別在此無區分意義。
///
/// XML **格式**群（`XML_MALFORMED` 等）**不在此列**——其現行公開碼與訊息為真
/// （ADR-0055 §3.2），維持重映。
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
/// ADR-0062 §3.1：**跨實例**的全樹句法比對。
///
/// 對 `xot` 可表示的 parsed-tree value **窮盡**（`ValueType` 恰七個變體）：
/// `descendants()` 走 Document／Element／Text／Comment／PI 五種，
/// attribute 與 namespace 宣告另由 element accessor 比。
///
/// **不在比對內**（lexical 層，非 node model 漏項，ADR-0062 §3.1）：
/// 元素的 lexical prefix、屬性書寫順序、namespace 宣告順序、
/// self-closing／CDATA／引號風格、XML 宣告。
///
/// # 每一個名字都比字串（ADR-0062 §2.4）
///
/// `NameId`／`PrefixId`／`NamespaceId` 都是 **arena 內的索引**，只在其所屬 `Xot`
/// 內有意義；兩個 `Xot` 對同一個名字可能 intern 出不同的 id。
/// **PI 的 `target()` 也是 `NameId`**——這一項曾在設計期的原型探針中被漏掉，
/// 因為該探針以「同一 bytes 解析兩次」測試、intern 順序恰同而測不出來。
/// 而 `delete` 正會移除可能含 unique name 的較早子樹，故 production 的
/// intern 順序**真的**會不同。由 `adr0062_跨實例的intern順序位移不影響判定` 釘住。
fn trees_equal(
    left: &Xot,
    left_root: Node,
    right: &Xot,
    right_root: Node,
    control: &ExecutionControl,
) -> Result<bool> {
    // streaming——不先收兩個 `Vec<Node>`（ADR-0062 §6 第 8 項）。
    let mut left_nodes = left.descendants(left_root);
    let mut right_nodes = right.descendants(right_root);
    let mut seen: u32 = 0;
    loop {
        seen = seen.wrapping_add(1);
        if seen % 4096 == 0 {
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
            // target 是 `NameId`——**必須比字串**（§2.4）。
            left.name_ns_str(x.target()) == right.name_ns_str(y.target()) && x.data() == y.data()
        }
        (Value::Document, Value::Document) => true,
        _ => false,
    }
}

/// 排序後的 `(namespace, local, value)` view——不逐鍵線性 `find`
/// （單元素最壞為平方，ADR-0062 §6 第 8 項）。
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

/// ADR-0062 §3.1 第 1 步（`delete`）：對輸入樹**就地**套用宣告的改動。
///
/// **接收已算出的選取結果**，不重算（ADR-0062 §6 第 7 項）。
/// **必須在 `P-3` 之後呼叫**——`P-3` 要用未改動的輸入帳本與 selector（§2.3）。
fn reconstruct_delete(xot: &mut Xot, doomed: Vec<Node>) -> Result<()> {
    for node in doomed {
        xot.remove(node)
            .map_err(|_| repair_error("XML_MUTATION_FAILED"))?;
    }
    Ok(())
}

/// ADR-0062 §3.1 第 1 步（`converge`）：同上。
///
/// **接收已算出的群**，不重算——converge 改完使用者後，`duplicate_groups()` 的
/// 「至少兩個成員各有使用者」納入條件**可能改變**（ADR-0062 §6 第 7 項）。
/// **必須在 `Q-5` 之後呼叫**（§2.3）。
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
                    .map(|canonical| (node, canonical.clone(), attribute_namespace, attribute_local))
            })
        })
        .collect();
    for (node, canonical, attribute_namespace, attribute_local) in targets {
        let namespace = xot.add_namespace(attribute_namespace);
        let style_name = xot.add_name_ns(attribute_local, namespace);
        xot.attributes_mut(node).insert(style_name, canonical);
    }
}

/// ADR-0030 §2.5 的 `P-1`／`P-2`／`P-3`。
/// ADR-0032 §2.6：`Q-1`–`Q-5`。
///
/// `Q-3`＋`Q-4`＋`Q-5` 是**純句法**的（不經投影），把輸出與輸入的差集刻畫為
/// 「若干 `text:style-name` 值由群成員換成該群 canonical 名」——§2.8.3 的承重
/// 論證掛在這三者上。`Q-1`／`Q-2` 為語意層的第二道確認。
fn verify_converge_postconditions(
    original_content: &[u8],
    styles: &[u8],
    rewritten_content: &[u8],
    family: StyleFamily,
    control: &ExecutionControl,
) -> Result<()> {
    // ADR-0065 §5.2.1：**production wrapper 是選取結果的唯一計算點**。
    // inner 收選取函數而非自己算，使測試能注入「executor 與 verifier 共用
    // 同一個錯誤選取結果」這個錯誤模型——**不留任何 test-only 符號**，
    // 測試與出貨走同一份接線。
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

    // Q-3：樣式定義逐 byte 未動（既不新增、不刪除、不修改）。
    // **保全域**＝ 全部 `office:automatic-styles` 容器的直接子定義
    // （ADR-0070 §2.1 的措辭上限，一字不得寬於此）；該域之外的定義子樹
    // 不在本保證內，見 `automatic_style_ledger()` 的說明與 ADR-0070 §6.1。
    if automatic_style_ledger(&original_xot, original_document)
        != automatic_style_ledger(&new_xot, new_document)
    {
        return Err(repair_error("REPAIR_POSTCONDITION_STYLE_MODIFIED"));
    }

    // Q-4／Q-5：逐節點平行走訪，任何差異必須是「群成員 → 該群 canonical」。
    // **選取只算一次**（ADR-0062 §6 第 7 項），由 wrapper 傳進來的 `select`。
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
    // ADR-0065 §3.2：`Q-7` 的輸入取自**這一次走訪的觀察**，不取自 `groups`。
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
            // Q-4：只有目標載體的 text:style-name 可以變，且其**舊值**必須是
            // 某個納入群的非 canonical 成員——否則就是不該被改的節點被改了。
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
            // Q-5：新值必須恰為**該處舊值所屬群**的 canonical 名。
            if canonical != after_value {
                return Err(repair_error(
                    "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_MISMATCH",
                ));
            }
            substitutions.insert((before_value.clone(), after_value.clone()));
        }
    }

    // Q-1／Q-2：語意層的第二道確認（獨立於上述句法檢查的程式路徑）。
    let (before, after) = projections_of(original_content, rewritten_content, styles, control)?;
    if before.stats.unresolved_style_refs != after.stats.unresolved_style_refs {
        return Err(repair_error("REPAIR_POSTCONDITION_DANGLING_REFERENCE"));
    }
    // 收斂改變 provenance（`style` 欄位）但不得改變任何屬性**值**，故只比
    // `(propertyKey, value)`——§2.6 的逐欄位範圍。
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
    // Q-6：**宣告差集重建**（ADR-0062 §3.1）。
    //
    // 排在 `Q-5` **之後**——`Q-4`／`Q-5` 要逐節點比對**原始 carrier 的屬性值**，
    // 就地 mutation 會毀掉它們的輸入（§2.3）。注意 `Q-3` 不受影響
    // （它只比 automatic-style 定義，而本重建不動定義），故 `Q-3` 不是這個
    // 順序要求的來源——ADR-0062 修訂 1 更正了草稿的這個錯誤。
    //
    // 上面的 `projections_of()` 讀的是 bytes 而非樹，故不受就地 mutation 影響。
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

    // `Q-7`：**選取健全性的獨立覆核**（ADR-0065 §3.2）。
    //
    // `substitutions` 取自 `Q-4`／`Q-5` 的**觀察**，不取自 `groups`
    // ——這是它獨立於分桶的關鍵。比對直接走樹，不經 `canonical_subtree()`。
    //
    // **前提**：`Q-3` 已通過（輸出定義 ≡ 輸入定義），故查輸出樹與 selector
    // 分群時看的定義同義。順序不可調換（ADR-0065 §3.2）。
    for (from, to) in &substitutions {
        let (Some(old_definition), Some(new_definition)) = (
            unique_definition(&new_xot, new_document, family, from),
            unique_definition(&new_xot, new_document, family, to),
        ) else {
            // 不存在或**不唯一**——後者是 ADR-0065 §3.2.1 的 exactly-one 臂。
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

/// 節點的屬性表（`namespace:local` → 值），供 `Q-4`／`Q-5` 的平行比對。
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
    // ADR-0065 §5.2.1：見 `verify_converge_postconditions` 的同型註解。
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

    // P-1：投影解析出的懸空樣式引用不得增加（與 §2.2 掃描無共用程式碼）。
    if before.stats.unresolved_style_refs != after.stats.unresolved_style_refs {
        return Err(repair_error("REPAIR_POSTCONDITION_DANGLING_REFERENCE"));
    }

    // P-2：computed style 零變化（§2.5.1 的逐欄位範圍）。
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
    // `skippedUnmappedProperties` 是**逐樣式加總**（auto ∪ common ∪ defaults），
    // 與 `autoContentStyles` 同類：刪除樣式必然使它下降，不得要求相等。
    // 只能要求不增加——保留樣式逐一未變由 `P-3` 保證，故任何下降都只可能
    // 來自被刪除者。
    if after.stats.skipped_unmapped_properties > before.stats.skipped_unmapped_properties {
        return Err(repair_error("REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"));
    }

    // P-3：只刪不改——保留者逐一未變，差集恰為判定為未引用者。
    let (original_xot, original_document) = parse(original_content, control)?;
    let (new_xot, new_document) = parse(rewritten_content, control)?;
    let original_ledger = automatic_style_ledger(&original_xot, original_document);
    let new_ledger = automatic_style_ledger(&new_xot, new_document);

    // 「保留者逐一未變」＝ 輸出帳本是輸入帳本的 multiset 子集（含 canonical 相等）。
    // 反過來說：輸出裡出現輸入沒有的 (identity, canonical) 組合，就是定義被改過。
    if !ledger_difference(&new_ledger, &original_ledger).is_empty() {
        return Err(repair_error("REPAIR_POSTCONDITION_STYLE_MODIFIED"));
    }

    // 「刪除集合恰為未引用候選」——**保留重數**地比對身分。
    let mut deleted: Vec<StyleIdentity> = ledger_difference(&original_ledger, &new_ledger)
        .into_iter()
        .map(|(identity, _)| identity)
        .collect();
    deleted.sort();
    // 選取只算一次，`P-3` 的 expected 與 `P-4` 的重建共用
    // （ADR-0062 §6 第 7 項：重建**接收**已算出的選取結果，不重算）。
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

    // §2.5.1 的交叉檢查：autoContentStyles 恰好減少**完全消失的 distinct 鍵數**
    // （ADR-0060 §3.1.1——拿 multiset 的 entry 數去對它會鑄出新的偽陽性）。
    let vanished = vanished_key_count(&original_ledger, &new_ledger);
    if before.stats.auto_content_styles != after.stats.auto_content_styles.saturating_add(vanished)
    {
        return Err(repair_error("REPAIR_POSTCONDITION_DELETION_SET_MISMATCH"));
    }

    // P-4：**宣告差集重建**（ADR-0062 §3.1）。
    //
    // 排在 `P-3` **之後**——`P-3` 要用未改動的輸入帳本與 selector（§2.3）。
    // 上面的 `projections_of()` 讀的是 bytes 而非樹，故不受就地 mutation 影響。
    //
    // **本道抓不到選取本身的錯誤**（重建與 executor 共用 `doomed`）。
    // 它只抓「executor 相對其宣告的任何偏差」。選取正確性由 `P-1`／`P-2` 提供
    // **部分、獨立**的 backstop——**不是完整的 selection oracle**，
    // 未承接的域見 ADR-0062 §3.3 與 §6 第 1 項。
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

    // `P-5`：**選取健全性的獨立覆核**（ADR-0065 §3.1）。
    //
    // 上面每一道都以**同一份選取結果**為前提，故「選錯了要刪的東西」
    // 對它們恆成立（ADR-0065 §1.1）。本道改問**輸出**：被刪的名字
    // 在 schema 分類的引用位址上還在不在。
    //
    // 掃**輸出**樹（`new_xot`），不受上面就地 mutation 影響。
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
// `G7` 原型（`ADR-0029` §2.6.1 的 `testBuildOnly` 槽位；裁決 `AI-12` 檢核點〇）
//
// **本節的每一條規則都出自已裁決定文，不是本實作的決定**——來源見
// `probes/2026-08-29k-g7-prototype/README.md` §1 的預先登錄假設。
// 與已裁文的任何歧異一律以具名 `D2′` 更正入帳，不得靜默吸收（`AI-12`(b) 第 3 條）。
// ============================================================================

/// 圍欄第 3 款：候選中**至少一處引用**者。引用語料同 `ADR-0074` §2.3
/// （`styles.xml` ＋ `content.xml` ＋ 其餘每一個 well-formed XML entry）。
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

/// 前置條件 `P1`：每個 `old(T)`，在本 package 內只被**一個元素**宣告。
///
/// 「宣告」＝任一元素帶 `style:name` 且其值等於該名。第二稿的 `P1` 量化對象是
/// （QName, family）**序對**，第二輪覆核者指出序對唯一不蘊含宣告唯一（`aa-A1`）。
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
            if let Some(value) = attribute(xot, node, STYLE_NAMESPACE, "name") {
                if let Some(slot) = counts.get_mut(value) {
                    *slot += 1;
                }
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

/// 前置條件 `P2′`（裁決 `AI-5.3` 第 1 點，裁決者所寫）。
///
/// `C` ＝ `styles.xml` 解析成功後，滿足圍欄第 1、2 款的全部 `style:name` 值
/// ——**宣告側候選，不查引用**。對 `styles.xml`／`content.xml` 以外的每一個
/// zip entry，其解壓後 payload 取得成功者，bytes 含任一 `UTF-8(c)` 即拒絕。
/// payload 取得失敗者依 `D-3`／`D-4` 既有臂處置，本操作不改。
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
        // payload 取得失敗者不在本條的域內——`D-3` 既有臂處置。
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

/// `G7` 原型的後置條件（`ADR-0079` §2.5）。
///
/// **重算一次，不信任執行路徑**（同 `ADR-0074` §2.4 的「整樹重建逐 byte 相等」）：
/// 自**輸入**重跑目標選擇、`P1`／`P2′`、命名 scheme 與 (a)(b)(c) 三類替換，
/// 再與實際輸出逐 byte 比較。
///
/// **一則登錄（候選 `D2′`）**：`ADR-0079` §2.5 的第 3 條（「每個 `new(T)` 等於
/// 以 §2.3 的述詞……自輸入重新求得之值」）在本實作下**被第 2 條完全涵蓋**——
/// 重算整棵樹即重算了新名。此為第三輪 `ac-A3` 所指同一形狀在新條文上的再現，
/// **本原型不自行處置**，依 `AI-12`(b) 第 2 條以具名歧異入帳，交裁決。
fn verify_rename_postconditions(
    original_content: &[u8],
    original_styles: &[u8],
    extra: &crate::package_update::ExtraParts,
    execution: &RepairExecution,
    control: &ExecutionControl,
) -> Result<()> {
    // 後置條件 1：宣告集合恰為兩個 part，且重寫表不逸出它。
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

    // 後置條件 2：自輸入重算，逐 byte 比較。原第 3 條依 `ADR-0079` `AJ-2` 刪除。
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

    // 後置條件 3：response 的（舊名 → 新名）對，以宣告站點鍵標識，重算一次比對。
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

/// `ADR-0079` §2.1 的宣告站點鍵：part、元素 QName、`style:family`、文件序。
///
/// 文件序取該元素在 `office:styles` 子節點序列中的位置——`P1` 保證舊名唯一，
/// 故本鍵在一次執行內兩兩相異。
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

/// `checker` 的**七條**指紋（`AH-4.2` 甲臂條件 2 與 5 所指）。
///
/// **一次性快照**，來源 `odfvalidator-lib` 的 `FragmentedStyleChecker`，
/// 快照日 2026-08-29。其比對語意的限定詞（`std::regex_search` 且無 multiline
/// ⇒ `^` 只錨在字串開頭）隨行於 `probes/2026-08-29a-fragmented-style-decomposition/`
/// §0。**本快照失效時，失效的是「新名不中檢」這條登錄，不是本操作的正確性。**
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

/// 裁決 `AH-4.2` 的命名 scheme，逐條實作。回 `(節點, 舊名, 新名)`，順序即指派序。
///
/// **本函式不作任何裁量**——六個甲臂條件、乙臂迴圈、`occupied` 的跨 family 聯集
/// 與計數器紀律全部出自裁決條文。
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
                return None; // 條件 2
            }
            let candidate: String = display // 條件 3
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect();
            if candidate.is_empty() || !is_generated_name_shape(&candidate) {
                return None; // 條件 4
            }
            if matches_any_checker_fingerprint(&candidate) {
                return None; // 條件 5
            }
            if occupied.contains(&candidate) {
                return None; // 條件 6
            }
            Some(candidate)
        });
        let new = readable.unwrap_or_else(|| {
            // 乙臂：`while ("ConvertedStyle" + n) ∈ occupied: n += 1`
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

/// §2.1 (a)(b)(c) 的改寫，逐 part 施行。
///
/// - (a) 目標宣告的 `style:name` 由 `old(T)` 變 `new(T)`；
/// - (b) 該宣告的 `style:display-name` **移除**；
/// - (c) 每一個經 `STYLE_REFERENCE_SOURCES` 分類為 `NodeRef ∪ Chain ∪ KnownUnread`
///   的屬性，**依其值形狀**改寫——`list_valued()` 者切空白 token，其餘整值比較。
///
/// **值形狀相依出自 `ADR-0066` §3.2.2 的凍結表**，不是本實作的裁量：55 個載體
/// 三元組中僅 6 個為清單值，其餘 49 個是單值（含無 OASIS 型別而依 §3.2.1 取整值者）。
fn rewrite_renamed_part(
    xot: &mut Xot,
    document: Node,
    part: &'static str,
    declarations: &[(Node, String, String)],
    mapping: &BTreeMap<String, String>,
) -> Result<()> {
    // (a)(b)：只在宣告所在的 part 施行。
    if part == "styles.xml" {
        let style_ns = xot.add_namespace(STYLE_NAMESPACE);
        let name_id = xot.add_name_ns("name", style_ns);
        let display_id = xot.add_name_ns("display-name", style_ns);
        for (node, _old, new) in declarations {
            xot.attributes_mut(*node).insert(name_id, new.clone());
            xot.attributes_mut(*node).remove(display_id);
        }
    }

    // (c)：分類載體，值形狀相依。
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

/// `occupied₀`＝`declared ∪ uiName ∪ dangling` 的**跨 family 聯集**（`AH-4.2`）。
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

    let harvest = |xot: &Xot,
                       document: Node,
                       declared: &mut BTreeSet<String>,
                       ui: &mut BTreeSet<String>| {
        for node in xot.descendants(document) {
            if let Some(name) = attribute(xot, node, STYLE_NAMESPACE, "name") {
                declared.insert(name.to_owned());
                let shown = attribute(xot, node, STYLE_NAMESPACE, "display-name").unwrap_or(name);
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

    /// 測試輔助：把 bytes 當成**已宣告為 XML** 的 part 放進語料。
    ///
    /// 依裁決 `D-3`，宣告為 XML 者讀不通即整個操作拒絕——故以本輔助建構的構造
    /// 走的是**有宣稱**的那一臂，不是 `D-4` 的無宣稱臂。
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
            .join("fixtures/p7/corpus")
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

    /// 造一份含 N 個未使用 paragraph automatic style 的 content.xml。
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
    fn 度量計出未使用的paragraph_automatic_style() {
        let content = content_with_unused(3);
        assert_eq!(
            measure_repair_metric(&drop_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control()).unwrap(),
            3
        );
    }

    #[test]
    fn 執行後度量下降且使用中的樣式被保留() {
        let content = content_with_unused(3);
        let (_, styles) = fixture_parts("P7-ODT-STYLE-CHAIN.odt");
        let execution =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &drop_op(), &control()).unwrap();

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
            "使用中的樣式須保留"
        );
        assert!(!rewritten.contains(r#"style:name="U0""#), "未使用者須移除");
    }

    #[test]
    fn 無可移除者時度量不改善() {
        let content = content_with_unused(0);
        let (_, styles) = fixture_parts("P7-ODT-STYLE-CHAIN.odt");
        let execution =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &drop_op(), &control()).unwrap();
        assert_eq!(execution.metric.before, 0);
        assert_eq!(execution.metric.after, 0);
        assert!(
            !execution
                .metric
                .direction
                .improved(execution.metric.before, execution.metric.after),
            "相等不算改善——冪等重跑第二次必須失敗"
        );
    }

    #[test]
    fn sabotage會重寫未宣告的part() {
        let content = content_with_unused(2);
        let (_, styles) = fixture_parts("P7-ODT-STYLE-CHAIN.odt");
        let operation = RepairOperation::ExperimentalDropUnusedParagraphStyles {
            sabotage_part: Some("styles.xml".to_owned()),
        };
        let execution =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &operation, &control()).unwrap();
        let rewritten: Vec<&str> = execution
            .rewritten
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(rewritten, vec!["content.xml", "styles.xml"]);
        assert_eq!(
            execution.declared_parts,
            vec!["content.xml".to_owned()],
            "宣告集合不含 styles.xml，G-1 必須據此攔下"
        );
    }

    // ---- ADR-0030 ----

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

    /// ADR-0051 §3.3 的**結構性釘樁**：`projections_of()` 必須把**輸出**餵給
    /// `projection_of_rewritten`，不是 `projection_of_source`。
    ///
    /// 為什麼需要這一格：protocol 面的訊息測試是**直餵核心碼**的，把側別分離
    /// 還原（兩側共用來源側包裝）它們照樣通過——被還原的正是「輸出側不得戴著
    /// β 的 cause」這個性質本身。
    ///
    /// 走 `verify_delete_postconditions`：它的投影在句法檢查**之前**，故
    /// 「來源投影得成、輸出投影不成」可構造。`verify_converge_postconditions`
    /// 的 `Q-3`／`Q-4`／`Q-5` 排在投影之前，同型輸入會先被句法閘攔下——
    /// 但兩者共用 `projections_of()`，**側別選擇只有一個決策點**，
    /// 故本測試對兩條路徑同時成立。
    #[test]
    fn adr0051_輸出側投影失敗發輸出側核心碼() {
        let styles = minimal_styles();
        let original = odt_content(
            &para_style("P1"),
            r#"<text:p text:style-name="P1">內文</text:p>"#,
        );
        // 輸出缺 `office:text`——投影以 `PROJECTION_DOCUMENT_FAMILY_UNSUPPORTED` 拒絕。
        let rewritten = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:automatic-styles/><office:body/></office:document-content>"#
        )
        .into_bytes();

        // 前置：同一份輸出擺在**來源**位置時，發的是來源側碼——兩碼確實不同，
        // 本測試才有鑑別力。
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
            "輸出側必須發自己的碼，否則會沿用 β 的「來源含有…」訊息"
        );
    }

    /// `styles` 為 automatic-styles 內容，`body` 為 office:text 內容。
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

    // ---- ADR-0063：親鏈前置條件改為 family-scoped ----

    /// 造一份 content.xml：`P1`(paragraph) 的 parent 指向 **common** 樣式 `Standard`，
    /// 另有一個 automatic 樣式也叫 `Standard`（family 由參數給定）。
    fn adr0063_doc(other_family: Option<&str>, other_name: &str) -> Vec<u8> {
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

    // ---- ADR-0068 第 10 款：同 (family, name) 重複定義 ----

    /// ADR-0068 §3.1 的固定形狀：`paragraph` 樣式 ＋ 指定 body。
    fn adr0068_doc(styles: &str, body: &str) -> Vec<u8> {
        odt_content(styles, body)
    }

    fn adr0068_style(name: &str, margin: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="{margin}"/></style:style>"#
        )
    }

    /// 走完整條 execute ＋ postcondition，回內部碼（`Ok` 表示全程通過）。
    fn adr0068_outcome(content: &[u8]) -> std::result::Result<(u64, u64), String> {
        let styles = minimal_styles();
        let op = RepairOperation::ConvergeDuplicateAutomaticStyles {
            style_family: StyleFamily::Paragraph,
        };
        let execution = execute_repair_operation(content, &styles, &crate::package_update::ExtraParts::default(), &op, &control())
            .map_err(|error| error.diagnostic().code.clone())?;
        verify_repair_postconditions(&op, content, &styles, &crate::package_update::ExtraParts::default(), &execution, &control())
            .map_err(|error| error.diagnostic().code.clone())?;
        Ok((execution.metric.before, execution.metric.after))
    }

    /// `D1`：歧義名是群的 **canonical**（改寫的 `to`）⇒ 第 10 款拒。
    ///
    /// **紅路徑**：本 ADR 之前，同一份輸入走到 `Q-7` 才被
    /// `REPAIR_POSTCONDITION_CONVERGENCE_TARGET_NOT_EQUIVALENT` 攔下，
    /// 公開碼說 precondition、實情是 postcondition、訊息是 fallback 泛句。
    #[test]
    fn adr0068_歧義名為canonical時第10款拒() {
        let content = adr0068_doc(
            &(adr0068_style("A", "0cm") + &adr0068_style("A", "0cm") + &adr0068_style("B", "0cm")),
            r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#,
        );
        assert_eq!(
            adr0068_outcome(&content),
            Err("REPAIR_DUPLICATE_STYLE_DEFINITION".to_owned())
        );
    }

    /// `D6`：歧義名是群的 **non-canonical**（改寫的 `from`）⇒ 同樣拒。
    #[test]
    fn adr0068_歧義名為non_canonical時第10款拒() {
        let content = adr0068_doc(
            &(adr0068_style("A", "0cm") + &adr0068_style("B", "0cm") + &adr0068_style("B", "0cm")),
            r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#,
        );
        assert_eq!(
            adr0068_outcome(&content),
            Err("REPAIR_DUPLICATE_STYLE_DEFINITION".to_owned())
        );
    }

    /// `D9`：歧義名只落在**非群桶**內 ⇒ 不參與改寫 ⇒ **必須仍接受**。
    ///
    /// 這是第 10 款**述詞窄度**的負控制。若述詞改寫成「有重複定義即拒」或
    /// 「歧義名 ∈ 任一指紋桶即拒」，本測試立刻變紅——那正是 ADR-0068 §2.5
    /// 拒絕那兩個措辭的理由（接受面收縮）。
    #[test]
    fn adr0068_歧義名不參與改寫時仍接受_非群桶() {
        let content = adr0068_doc(
            &(adr0068_style("X", "0cm")
                + &adr0068_style("Y", "0cm")
                + &adr0068_style("V", "5cm")
                + &adr0068_style("W", "5cm")
                + &adr0068_style("W", "7cm")),
            r#"<text:p text:style-name="X">x</text:p><text:p text:style-name="Y">y</text:p><text:p text:style-name="W">w</text:p>"#,
        );
        assert_eq!(adr0068_outcome(&content), Ok((1, 0)));
    }

    /// `D10`：歧義名是群的**孤兒成員**（在 `members` 內、不在 `with_users` 內）
    /// ⇒ 不參與改寫 ⇒ **必須仍接受**。
    ///
    /// 若述詞改寫成「歧義名 ∈ 群 `members` 即拒」，本測試變紅。
    #[test]
    fn adr0068_歧義名不參與改寫時仍接受_群孤兒成員() {
        let content = adr0068_doc(
            &(adr0068_style("P", "0cm")
                + &adr0068_style("Q", "0cm")
                + &adr0068_style("R", "0cm")
                + &adr0068_style("R", "9cm")),
            r#"<text:p text:style-name="P">p</text:p><text:p text:style-name="Q">q</text:p>"#,
        );
        assert_eq!(adr0068_outcome(&content), Ok((1, 0)));
    }

    /// 正控制：無重複定義 ⇒ 行為與本 ADR 之前逐項相同。
    #[test]
    fn adr0068_無重複定義時行為不變() {
        let content = adr0068_doc(
            &(adr0068_style("A", "0cm") + &adr0068_style("B", "0cm")),
            r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#,
        );
        assert_eq!(adr0068_outcome(&content), Ok((1, 0)));
    }

    /// 第 10 款**只在來源側行使**：把上一根的輸出餵回去，不得因引擎自己的
    /// 產出而被擋（`Q-3` 保證定義不動，故多重性兩側相同——本測試釘住
    /// 「來源側限定」這個條件真的有效，而不是碰巧沒觸發）。
    #[test]
    fn adr0068_第10款不在改寫後側行使() {
        let content = adr0068_doc(
            &(adr0068_style("A", "0cm") + &adr0068_style("A", "0cm") + &adr0068_style("B", "0cm")),
            r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#,
        );
        let (xot, document) = parse(&content, &control()).expect("parse");
        let candidates = converge_candidates(&xot, document, StyleFamily::Paragraph);
        // 來源側：拒。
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
        // 改寫後側：同一份輸入、同一組候選，第 10 款不得行使。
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

    // ---- ADR-0070：帳本容器域擴為全部 `office:automatic-styles` ----
    //
    // 全部釘**處置後**行為（ADR-0070 §5.2）。**構造標籤說明**：`N1`–`N5` 沿用
    // ADR-0068 封存量測的標籤；`delete` 側的跨容器未引用構造在封存量測裡叫
    // `E1`／`E2`，與 ADR-0068 §1.4 的 `E1`–`E5`（單容器重複定義構造）同名異物，
    // 故入 repo 一律改稱**跨容器未引用構造**，不在測試名或註解裡重用 `E1`–`E5`。

    /// 多容器 content.xml：`blocks` 的每一項產出一個 `office:automatic-styles`
    /// 容器，順序即文件序。
    ///
    /// **為什麼需要這個 helper**：`odt_content()` 只吐一個容器，而單容器文件
    /// 在定義上分不開兩種帳本寬度（ADR-0070 §6 第 4 項登錄的盲區）——既有邊界
    /// 構造的零翻轉因此不構成任何一側不受影響的證據。
    fn adr0070_doc(blocks: &[&str], body: &str) -> Vec<u8> {
        let containers: String = blocks
            .iter()
            .map(|block| format!("<office:automatic-styles>{block}</office:automatic-styles>"))
            .collect();
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0">{containers}<office:body><office:text>{body}</office:text></office:body></office:document-content>"#
        )
        .into_bytes()
    }

    /// 巢狀構造：把一個 `text:p` **載體**放進 `style:style` 定義子樹內
    /// （`probes/2026-08-22-adr-0068-probes/nested_definition_carrier_probe.py`
    /// 的 `nested()`）。executor 以載體 tag 過濾整樹，會改寫這個 `text:style-name`。
    fn adr0070_nested(name: &str, margin: &str, reference: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="{margin}"/><text:p text:style-name="{reference}">inside-definition</text:p></style:style>"#
        )
    }

    const ADR0070_AB_BODY: &str =
        r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#;
    const ADR0070_A_BODY: &str = r#"<text:p text:style-name="A">a</text:p>"#;

    /// `delete` 走完整條 execute ＋ postcondition，回 `(before, after, 輸出)`
    /// 或內部碼。
    fn adr0070_delete_outcome(content: &[u8]) -> std::result::Result<(u64, u64, String), String> {
        let styles = minimal_styles();
        let op = delete_op();
        let execution = execute_repair_operation(content, &styles, &crate::package_update::ExtraParts::default(), &op, &control())
            .map_err(|error| error.diagnostic().code.clone())?;
        verify_repair_postconditions(&op, content, &styles, &crate::package_update::ExtraParts::default(), &execution, &control())
            .map_err(|error| error.diagnostic().code.clone())?;
        Ok((
            execution.metric.before,
            execution.metric.after,
            String::from_utf8(execution.rewritten[0].1.clone()).unwrap(),
        ))
    }

    /// ADR-0070 §2 的處置本身：帳本必須登錄**第二個**容器的定義。
    ///
    /// 這是擴域的直接釘樁——帳本改回 `.find` 即紅。同一格併釘
    /// 「容器**直接子節點**的收錄規則不變」：巢狀於 `style:style` 內的定義
    /// 不是容器的直接子節點，擴域後仍**不**登錄（該未防護類與容器枚舉正交，
    /// 登錄於 ADR-0070 §6.1，處置歸 ADR-0072）。
    #[test]
    fn adr0070_帳本登錄全部容器的直接子定義() {
        let second = format!(
            r#"<style:style style:name="OUTER" style:family="paragraph"><style:style style:name="INNER" style:family="paragraph"/></style:style>{}"#,
            adr0068_style("B", "9cm")
        );
        let content = adr0070_doc(&[&adr0068_style("A", "0cm"), &second], ADR0070_A_BODY);
        let (xot, document) = parse(&content, &control()).expect("parse");
        let names: Vec<String> = automatic_style_ledger(&xot, document)
            .into_iter()
            .map(|((_, name), _)| name)
            .collect();
        assert_eq!(
            names,
            vec!["A".to_owned(), "B".to_owned(), "OUTER".to_owned()],
            "第二容器的直接子定義必須登錄；巢狀於 `style:style` 內的 INNER 不得登錄"
        );
    }

    /// `N1`：巢狀載體在**第二**容器的定義內、引用名（`B`）在 rename map 內
    /// ⇒ 處置後由 `success` 轉拒。
    ///
    /// 這是 ADR-0070 §1.1 的第一個具名缺陷見證——處置前 plan＋commit 皆
    /// `success` 而該定義的 `text:style-name` 被靜默由 `B` 改成 `A`，
    /// `Q-3` 的「既不新增、不刪除、不修改」對它為假。
    #[test]
    fn adr0070_第二容器內巢狀載體改寫轉拒_n1型() {
        let content = adr0070_doc(
            &[
                &(adr0068_style("A", "0cm") + &adr0068_style("B", "0cm")),
                &(adr0070_nested("A", "9cm", "B") + &adr0068_style("B", "9cm")),
            ],
            ADR0070_AB_BODY,
        );
        assert_eq!(
            adr0068_outcome(&content),
            Err("REPAIR_POSTCONDITION_STYLE_MODIFIED".to_owned())
        );
    }

    /// `N4`：巢狀載體放進一個**只定義一次**的名（`C`）內。
    ///
    /// 全文件無任何重複名 ⇒ **任何寬度的 ADR-0068 第 10 款都不觸發**，
    /// 故本格證明此缺陷類與重複定義**正交**（ADR-0070 §1.1）。
    #[test]
    fn adr0070_第二容器內單次定義的巢狀載體改寫轉拒_n4型() {
        let content = adr0070_doc(
            &[
                &(adr0068_style("A", "0cm") + &adr0068_style("B", "0cm")),
                &adr0070_nested("C", "9cm", "B"),
            ],
            ADR0070_AB_BODY,
        );
        assert_eq!(
            adr0068_outcome(&content),
            Err("REPAIR_POSTCONDITION_STYLE_MODIFIED".to_owned())
        );
    }

    /// `N2`／`N5`：巢狀載體在**第一**容器 ⇒ 處置前後皆拒（負控制）。
    ///
    /// 這兩格釘住擴域**沒有動到**第一容器本來就有的防護；同時它們與
    /// `N1`／`N4` 共用內部碼，證明翻轉的是**視野**而非判別式。
    #[test]
    fn adr0070_第一容器內巢狀載體仍拒_n2與n5型() {
        let n2 = adr0070_doc(
            &[
                &(adr0070_nested("A", "0cm", "B") + &adr0070_nested("B", "0cm", "B")),
                &(adr0068_style("A", "9cm") + &adr0068_style("B", "9cm")),
            ],
            ADR0070_AB_BODY,
        );
        let n5 = adr0070_doc(
            &[
                &(adr0068_style("A", "0cm")
                    + &adr0068_style("B", "0cm")
                    + &adr0070_nested("C", "3cm", "B")),
                &adr0068_style("D", "9cm"),
            ],
            ADR0070_AB_BODY,
        );
        for (label, content) in [("N2", n2), ("N5", n5)] {
            assert_eq!(
                adr0068_outcome(&content),
                Err("REPAIR_POSTCONDITION_STYLE_MODIFIED".to_owned()),
                "{label} 型在處置前後都必須拒"
            );
        }
    }

    /// `N3`：巢狀載體的引用名（`Z`）**不在** rename map 內 ⇒ 仍受理（受理控制）。
    ///
    /// 鑑別力所在：若擴域被誤寫成「容器內有巢狀載體就拒」，本格立刻變紅——
    /// 拒絕必須來自「改寫確實動到定義」，不是來自巢狀本身。
    #[test]
    fn adr0070_巢狀載體不在rename_map內仍受理_n3型() {
        let content = adr0070_doc(
            &[
                &(adr0070_nested("A", "0cm", "Z") + &adr0070_nested("B", "0cm", "Z")),
                &(adr0068_style("A", "9cm") + &adr0068_style("B", "9cm")),
            ],
            ADR0070_AB_BODY,
        );
        assert_eq!(adr0068_outcome(&content), Ok((1, 0)));
    }

    /// **跨容器未引用構造**（封存量測標籤 `E1`／`E2`）：同 `(family, name)` 鍵
    /// 跨容器出現的未引用定義，處置前由 `P-3` 交叉檢查偽陽性拒絕
    /// （內部碼 `REPAIR_POSTCONDITION_DELETION_SET_MISMATCH`），處置後受理。
    ///
    /// 兩格分別是同鍵**同內容**與同鍵**內容相異**——後者證明受理不是靠
    /// 「兩份剛好相等」蒙混過關。`Ok` 即代表 `P-3` 通過且 metric 改善。
    #[test]
    fn adr0070_跨容器同鍵未引用定義受理() {
        let identical = adr0070_doc(
            &[
                &(adr0068_style("A", "0cm") + &adr0068_style("U", "3cm")),
                &adr0068_style("U", "3cm"),
            ],
            ADR0070_A_BODY,
        );
        let divergent = adr0070_doc(
            &[
                &(adr0068_style("A", "0cm") + &adr0068_style("U", "3cm")),
                &adr0068_style("U", "7cm"),
            ],
            ADR0070_A_BODY,
        );
        for (label, content) in [("同內容", identical), ("內容相異", divergent)] {
            let (before, after, _) = adr0070_delete_outcome(&content)
                .unwrap_or_else(|code| panic!("{label}：處置後必須受理，實得 {code}"));
            assert!(before > after, "{label}：metric 必須改善");
            assert_eq!((before, after), (1, 0), "{label}");
        }
    }

    /// **限制記錄**（封存量測標籤 `E3`）：未引用定義**只**在第二容器時，
    /// executor 與 selector 看不見它，metric 不改善。
    ///
    /// 本格釘住的是 ADR-0070 §6 第 1 項登錄的**限制，不是背書**——處置只擴
    /// 帳本（防護側）的容器域，**不動** executor 與 selector 的視野，兩者
    /// 維持第一容器（§4 的 metric 語意）。日後變更該視野的 ADR 必須翻改本格
    /// 並自行承接。
    #[test]
    fn adr0070_限制_只在第二容器的未引用定義不被刪除() {
        let content = adr0070_doc(
            &[&adr0068_style("A", "0cm"), &adr0068_style("U", "3cm")],
            ADR0070_A_BODY,
        );
        let (before, after, output) = adr0070_delete_outcome(&content).expect("執行不得失敗");
        assert_eq!(before, after, "第一容器視野看不見它 ⇒ metric 不改善");
        assert!(
            output.contains(r#"style:name="U""#),
            "第二容器內的未引用定義仍留在輸出"
        );
    }

    /// **限制記錄**（封存量測標籤 `E4`）：兩個容器各有一個相異的未引用定義，
    /// 只有第一容器那個被刪。
    ///
    /// 同上——所釘為 ADR-0070 §6 第 1 項的登錄限制，非背書。
    #[test]
    fn adr0070_限制_只刪第一容器內的未引用定義() {
        let content = adr0070_doc(
            &[
                &(adr0068_style("A", "0cm") + &adr0068_style("U", "3cm")),
                &adr0068_style("V", "7cm"),
            ],
            ADR0070_A_BODY,
        );
        let (before, after, output) = adr0070_delete_outcome(&content).expect("執行不得失敗");
        assert_eq!((before, after), (1, 0));
        assert!(!output.contains(r#"style:name="U""#), "第一容器的 U 被刪");
        assert!(
            output.contains(r#"style:name="V""#),
            "第二容器的 V 不在 executor 視野內，仍留在輸出"
        );
    }

    fn adr0063_precondition(content: &[u8]) -> std::result::Result<u64, String> {
        measure_repair_metric(&delete_op(), content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control())
            .map_err(|error| error.diagnostic().code.clone())
    }

    /// `T1`：跨 family 的同名假命中**不再誤拒**。
    #[test]
    fn adr0063_跨family同名不再誤判為親鏈() {
        // 對照：不同名 ⇒ 本來就通過
        assert_eq!(
            adr0063_precondition(&adr0063_doc(Some("text"), "TX")),
            Ok(1),
            "對照組"
        );
        // 標的：同名但不同 family ⇒ 修法後通過，且 metric 與對照相同
        assert_eq!(
            adr0063_precondition(&adr0063_doc(Some("text"), "Standard")),
            Ok(1),
            "跨 family 同名不得被判為親鏈"
        );
    }

    /// `T2`：**同 family** 的真實親鏈仍被拒——`paragraph` 與 `text` 各一格。
    #[test]
    fn adr0063_同family的真實親鏈仍被拒() {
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
                adr0063_precondition(&content),
                Err("REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED".to_owned()),
                "{family} 的同 family 真鏈必須維持被拒"
            );
        }
    }

    /// `T3a`–`T3d`：**缺／空 family 的四個方向全部保守拒絕**。
    ///
    /// 初稿的 literal 實作在「child 有 family、candidate 缺 family」那一格會**放行**
    /// ——本鍵釘住 ADR-0063 §3.1 的對稱規則。
    #[test]
    fn adr0063_缺或空family的四個方向皆保守拒絕() {
        // T3b／T3d：child 有 family（paragraph），candidate 缺／空 family
        for candidate_family in [None, Some("")] {
            assert_eq!(
                adr0063_precondition(&adr0063_doc(candidate_family, "Standard")),
                Err("REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED".to_owned()),
                "candidate family={candidate_family:?} 必須保守拒絕"
            );
        }
        // T3a／T3c：child 缺／空 family，candidate 有 family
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
                adr0063_precondition(&content),
                Err("REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED".to_owned()),
                "child family={child_family:?} 必須保守拒絕"
            );
        }
    }

    /// `T5`：**空名稱的同 family 真鏈仍被拒**。
    ///
    /// ADR-0063 §2.1：`referenced_tokens()` 用 `split_whitespace()`，空名稱產生
    /// **0 個 token** ⇒ 保守掃描**不承接**這一類。本 ADR 的改動**不得**損及
    /// ADR-0030 §2.3 對它的覆蓋——同 family 在 `(family, name)` 下仍同鍵。
    #[test]
    fn adr0063_空名稱的同family真鏈仍被拒() {
        let styles = concat!(
            r#"<style:style style:name="" style:family="paragraph">"#,
            r#"<style:paragraph-properties fo:margin-top="1cm"/></style:style>"#,
            r#"<style:style style:name="CHILD" style:family="paragraph" style:parent-style-name="">"#,
            r#"<style:paragraph-properties fo:margin-top="2cm"/></style:style>"#
        );
        let content = odt_content(styles, r#"<text:p text:style-name="P1">x</text:p>"#);
        assert_eq!(
            adr0063_precondition(&content),
            Err("REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED".to_owned()),
            "空名稱的同 family 真鏈必須維持被拒（保守掃描不承接它）"
        );
    }

    /// `S4`：`converge` 的前置處置**完全不變**——用**真的** duplicate group ＋ 親鏈，
    /// 不走 `in_group.is_empty()` 的平凡路徑。
    #[test]
    fn adr0063_converge的前置處置不變() {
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
        // 兩個同指紋、各有使用者的成員 ⇒ 真的有 duplicate group
        let styles = format!("{}{}", same("A1", ""), same("A2", ""));
        let content = odt_content(
            &styles,
            r#"<text:p text:style-name="A1">a</text:p><text:p text:style-name="A2">b</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(&converge_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control())
                .map_err(|error| error.diagnostic().code.clone()),
            Ok(1),
            "有可收斂群時 converge 必須通過前置"
        );
        // 群內成員帶 automatic→automatic 親鏈 ⇒ converge 仍以自己的款項拒絕。
        // **兩個成員都要帶同一個 parent**——只有一個帶時指紋不同、群不成立，
        // 親鏈檢查（只走群內成員）根本不會跑。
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
            measure_repair_metric(&converge_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control())
                .map_err(|error| error.diagnostic().code.clone()),
            Err("REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED".to_owned()),
            "converge 的親鏈款項不得被本 ADR 改變"
        );
    }

    // ---- ADR-0062：宣告差集重建 ----

    /// 造一份同時滿足兩個操作前置的 content.xml。
    fn adr0062_doc(styles: &str, body: &str) -> Vec<u8> {
        odt_content(styles, body)
    }

    fn adr0062_forged(op: &RepairOperation, rewritten: Vec<u8>, before: u64) -> RepairExecution {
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

    /// 真實執行後對輸出做**恰好一次**替換，再送後置條件。
    fn adr0062_tamper(
        op: &RepairOperation,
        content: &[u8],
        from: &str,
        to: &str,
    ) -> std::result::Result<(), String> {
        let execution =
            execute_repair_operation(content, &minimal_styles(), &crate::package_update::ExtraParts::default(), op, &control()).expect("execute");
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        let tampered = out.replacen(from, to, 1);
        assert_ne!(tampered, out, "竄改必須實際套用：{from}");
        let forged = adr0062_forged(op, tampered.into_bytes(), execution.metric.before);
        verify_repair_postconditions(op, content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &forged, &control())
            .map_err(|error| error.diagnostic().code.clone())
    }

    fn adr0062_delete_doc() -> Vec<u8> {
        // `P1` 的定義內刻意放一段文字（`DEFTEXT`）——`canonical_style()` 只遞迴
        // element 子節點，故此前對它的改動漏放。
        let p1 = r#"<style:style style:name="P1" style:family="paragraph">DEFTEXT<style:paragraph-properties fo:margin-top="0cm"/></style:style>"#;
        adr0062_doc(
            &format!("{}{}", p1, para_style("ORPHAN0")),
            concat!(
                r#"<text:p text:style-name="P1">alpha</text:p>"#,
                r#"<!--keep--><?keep data?>"#,
                r#"<text:bookmark text:name="mark"/>stray"#
            ),
        )
    }

    /// `T1`–`T5`：`delete` 的**位置性**盲區——投影涵蓋不到的地方，
    /// 本 ADR 之前一律漏放，之後一律 `UNEXPECTED_REWRITE`。
    #[test]
    fn adr0062_delete的位置性盲區全部關閉() {
        let content = adr0062_delete_doc();
        // 每一格帶**期望碼**——本 ADR 之前全部漏放的，期望
        // `UNEXPECTED_REWRITE`；投影本來就看得到的，維持既有的碼（`S4` 的一部分）。
        let cases: &[(&str, &str, &str, &str)] = &[
            (
                "T1 非投影元素改名",
                "text:bookmark",
                "text:bookmarkX",
                "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            ),
            (
                "T3 非樣式屬性改值",
                r#"text:name="mark""#,
                r#"text:name="markX""#,
                "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            ),
            (
                "T4 投影外的裸文字",
                ">stray<",
                ">strayX<",
                "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            ),
            // ADR-0064 起這一格由 `P-3` 而非 `P-4` 攔下——帳本的規範化序列化
            // 現在**看得見** `style:style` 的文字子節點（ADR-0064 §1.2），
            // 而 `P-3` 排在 `P-4` 之前。攔下的事實不變，攔下的**道**變了。
            (
                "T5 樣式定義內的文字",
                ">DEFTEXT<",
                ">DEFTEXX<",
                "REPAIR_POSTCONDITION_STYLE_MODIFIED",
            ),
            (
                "T6a comment 改內容",
                "<!--keep-->",
                "<!--keepX-->",
                "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            ),
            (
                "T6b PI 改內容",
                "<?keep data?>",
                "<?keep dataX?>",
                "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE",
            ),
            // 對照：投影**看得到**的本文文字，仍由既有的 `P-2` 攔下（碼不變）
            (
                "C1 投影可見的本文文字",
                ">alpha<",
                ">alphaX<",
                "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED",
            ),
        ];
        for (label, from, to, expected) in cases {
            let code = adr0062_tamper(&delete_op(), &content, from, to)
                .expect_err(&format!("{label} 必須被攔下"));
            assert_eq!(&code, expected, "{label} 的碼不對");
        }
    }

    /// `T7`：**namespace 宣告**——兩個操作的**共同**盲區。
    #[test]
    fn adr0062_未使用的namespace宣告改動被攔下() {
        let content = adr0062_delete_doc();
        let code = adr0062_tamper(
            &delete_op(),
            &content,
            "<office:document-content ",
            r#"<office:document-content xmlns:zz="urn:zz" "#,
        )
        .expect_err("新增未使用的 xmlns 必須被攔下");
        assert_eq!(code, "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE");
    }

    /// `T9`：`automatic-styles` 內新增**非 `style:style`** 子元素——
    /// 帳本只收 `style:style`，故此前漏放。
    #[test]
    fn adr0062_automatic_styles內新增非style元素被攔下() {
        let content = adr0062_delete_doc();
        let code = adr0062_tamper(
            &delete_op(),
            &content,
            "</office:automatic-styles>",
            r#"<text:list-style style:name="L1"/></office:automatic-styles>"#,
        )
        .expect_err("新增非 style:style 子元素必須被攔下");
        assert_eq!(code, "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE");
    }

    /// `T10`／`T11`：`converge` 的**維度性**盲區——它全樹每節點都比，
    /// 但**只比屬性表**，故元素改名與文字改值此前漏放。
    #[test]
    fn adr0062_converge的維度性盲區全部關閉() {
        let same = |name: &str| {
            format!(
                r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>"#
            )
        };
        let content = adr0062_doc(
            &format!("{}{}", same("A1"), same("A2")),
            r#"<text:p text:style-name="A1">alpha</text:p><text:p text:style-name="A2">beta</text:p>"#,
        );
        // T11：文字內容改值
        let code = adr0062_tamper(&converge_op(), &content, ">alpha<", ">alphaX<")
            .expect_err("文字改值必須被攔下");
        assert_eq!(code, "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE");
    }

    /// `T12`：**輸出＝輸入**、metric 宣稱有改善。
    ///
    /// `Q-4`／`Q-5` 刻畫的是「**若有**差異必須是群成員→canonical」，
    /// 空差集恆滿足；而 `G-2` 的 metric 從不由 `rewritten` 重新導出。
    /// ⇒ 本 ADR 之前這一格**漏放**。
    #[test]
    fn adr0062_converge對什麼都沒做的輸出不再放行() {
        let same = |name: &str| {
            format!(
                r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>"#
            )
        };
        let content = adr0062_doc(
            &format!("{}{}", same("A1"), same("A2")),
            r#"<text:p text:style-name="A1">alpha</text:p><text:p text:style-name="A2">beta</text:p>"#,
        );
        // 真實執行取得序列化形式，再把它整份換成「未收斂」的樣子
        let execution =
            execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &converge_op(), &control())
                .expect("execute");
        assert!(execution.metric.before > 0, "本 fixture 必須真的有可收斂群");
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        let noop = out.replacen(
            r#"text:style-name="A1">beta"#,
            r#"text:style-name="A2">beta"#,
            1,
        );
        assert_ne!(noop, out);
        let forged = adr0062_forged(&converge_op(), noop.into_bytes(), execution.metric.before);
        let error = verify_repair_postconditions(&converge_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &forged, &control())
        .expect_err("輸出等於輸入而 metric 宣稱有改善，必須被攔下");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"
        );
    }

    /// **對照**：未竄改的真實輸出必須通過（`S1` 的最小形式）。
    #[test]
    fn adr0062_真實輸出不被新道拒絕() {
        for (op, content) in [
            (delete_op(), adr0062_delete_doc()),
            (delete_text_op(), adr0062_delete_doc()),
        ] {
            let execution = execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &op, &control())
                .expect("execute");
            verify_repair_postconditions(&op, &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
                .expect("真實輸出不得被新道拒絕");
        }
    }

    /// `S7`：**跨實例的 intern 順序位移**不得影響判定（ADR-0062 §2.4）。
    ///
    /// `PI` 的 `target()` 是 `NameId`，只在其所屬 `Xot` 內有意義。
    /// `delete` 會移除可能含 unique name 的較早子樹 ⇒ 兩側 intern 順序**真的**會不同。
    #[test]
    fn adr0062_跨實例的intern順序位移不影響判定() {
        let mut left = Xot::new();
        // 左側先 intern 一批只出現在「將被刪除的子樹」裡的名字
        let left_root = left
            .parse(r#"<r xmlns:t="urn:t"><t:z1/><t:z2/><t:z3/><?keep d?>x</r>"#)
            .unwrap();
        let mut right = Xot::new();
        let right_root = right
            .parse(r#"<r xmlns:t="urn:t"><?keep d?>x</r>"#)
            .unwrap();
        // 兩棵樹的 PI target 字串相同、raw id 不同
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
            "字串必須相同"
        );
        // 把左側的三個 z 元素刪掉，使兩棵樹**內容相同但 intern 順序不同**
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
            "intern 順序不同但內容相同 ⇒ 必須判等"
        );
        // 負向：PI data 不同 ⇒ 必須判不等
        let mut other = Xot::new();
        let other_root = other
            .parse(r#"<r xmlns:t="urn:t"><?keep dX?>x</r>"#)
            .unwrap();
        assert!(
            !trees_equal(&left, left_root, &other, other_root, &control()).unwrap(),
            "PI data 不同 ⇒ 必須判不等"
        );
    }

    /// `S1c`：**病理母體**——這些形狀本 ADR 之前沒有被任何測試涵蓋，
    /// 而它們正是新 gate 最可能誤報（偽陽性）的地方。
    ///
    /// 涵蓋：pretty-printed 空白 ＋ 相鄰 text consolidation、連續與非連續的多處刪除、
    /// comment／PI 夾在被刪節點之間、深層 namespace scope、同 `(family,name)` 重複、
    /// 兩個 family、converge 的多群與部分使用者。
    #[test]
    fn adr0062_病理母體上真實輸出不被拒絕() {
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
                "pretty-printed 空白 ＋ 相鄰 text consolidation",
                format!("\n  {}\n  {}\n  {}\n  ", para_style("KEEP"), orphan("A"), orphan("B")),
                r#"<text:p text:style-name="KEEP">x</text:p>"#.to_owned(),
            ),
            (
                "連續多處刪除",
                format!("{}{}{}{}", para_style("KEEP"), orphan("A"), orphan("B"), orphan("C")),
                r#"<text:p text:style-name="KEEP">x</text:p>"#.to_owned(),
            ),
            (
                "非連續刪除（被保留者隔開）",
                format!(
                    "{}{}{}{}{}",
                    orphan("A"), para_style("KEEP"), orphan("B"), para_style("KEEP2"), orphan("C")
                ),
                r#"<text:p text:style-name="KEEP">x</text:p><text:p text:style-name="KEEP2">y</text:p>"#.to_owned(),
            ),
            (
                "comment／PI 夾在被刪節點之間",
                format!(
                    "{}<!--c1-->{}<?pi d?>{}",
                    para_style("KEEP"), orphan("A"), orphan("B")
                ),
                r#"<text:p text:style-name="KEEP">x</text:p><!--body--><?bodypi d?>"#.to_owned(),
            ),
            (
                "同 (family,name) 重複的孤兒",
                format!("{}{}{}", para_style("KEEP"), orphan("DUP"), orphan("DUP")),
                r#"<text:p text:style-name="KEEP">x</text:p>"#.to_owned(),
            ),
            (
                "兩個 family 並存",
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
                let Ok(execution) =
                    execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &op, &control())
                else {
                    continue; // 前置擋下者不在本鍵範圍
                };
                verify_repair_postconditions(&op, &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
                .unwrap_or_else(|error| {
                    panic!("{label} 的真實輸出被拒：{}", error.diagnostic().code)
                });
            }
        }
    }

    /// `S1c`（converge 分支）：**多群 ＋ 部分使用者**。
    #[test]
    fn adr0062_converge多群與部分使用者的真實輸出不被拒絕() {
        let styled = |name: &str, margin: &str| {
            format!(
                r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="{margin}"/></style:style>"#
            )
        };
        // 兩個指紋群：{G1a,G1b} 與 {G2a,G2b}；另有一個無使用者的 LONE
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
        let execution =
            execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &converge_op(), &control())
                .expect("execute");
        assert!(execution.metric.before >= 2, "本 fixture 必須有多群可收斂");
        verify_repair_postconditions(&converge_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .expect("多群收斂的真實輸出不得被拒");
    }

    /// `S1d`：**property differential**——對一批決定性生成的 accepted tree，
    /// `execute` 的真實輸出**必須**通過新 gate。
    ///
    /// 這把 `S1`／`S1b`／`S1c` 的有限樣本升為一條性質：
    /// 「只要 executor 只做它宣告的事，重建就必然相符」。
    #[test]
    fn adr0062_property_differential_真實輸出恆通過() {
        // 決定性偽隨機（不用 rand，避免相依）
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
                let Ok(execution) =
                    execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &op, &control())
                else {
                    continue;
                };
                verify_repair_postconditions(&op, &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
                .unwrap_or_else(|error| {
                    panic!(
                        "case {case}（orphans={orphans} keeps={keeps} dups={dups}）的真實輸出被拒：{}",
                        error.diagnostic().code
                    )
                });
                checked += 1;
            }
        }
        assert!(checked >= 64, "行使的格數過少：{checked}");
    }

    // ---- ADR-0060：帳本改為保留重數的 family-aware multiset ----

    /// 缺 `style:family` 的定義（ADR-0029 的接受面內可達，schema 不合規）。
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

    /// `T1`／`T1b`：合法的跨 family 同名不再使後置條件誤報。
    #[test]
    fn adr0060_跨family同名不再誤報() {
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
            let execution =
                execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &op, &control()).unwrap();
            assert_eq!(execution.metric.before, expected_before);
            assert_eq!(execution.metric.after, 0);
            verify_repair_postconditions(&op, &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
                .expect("跨 family 同名是合法輸入，後置條件不得誤報");
        }
    }

    /// `T2`：判定**不依賴**兩個定義的書寫順序（ADR-0060 §1.4）。
    #[test]
    fn adr0060_後置條件不依賴定義的書寫順序() {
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
                let execution =
                    execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &op, &control()).unwrap();
                verify_repair_postconditions(&op, &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
                .expect("四種 (位置 × family) 組合的結果必須相同");
            }
        }
    }

    /// `T2b`：**偽造**「保留目標 family 的候選、改刪另一個 family 的同名樣式」。
    ///
    /// 這一鍵才是辨識半套實作的那一個——`expected` 若仍只收名稱，
    /// 正常執行的四格（`T2`）照樣全過，只有這裡會紅。
    #[test]
    fn adr0060_偽造的錯family刪除被攔下() {
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                para_style("T1"),
                text_style("T1")
            ),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        // 目標是 paragraph/T1，偽造輸出卻留下它、改刪 text/T1。
        let forged = odt_content(
            &format!("{}{}", para_style("P1"), para_style("T1")),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        let error = verify_repair_postconditions(&delete_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &forged_delete_execution(forged, 1, 0), &control())
        .expect_err("刪錯 family 必須被攔下");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_DELETION_SET_MISMATCH"
        );
    }

    /// `T4`：同根因的第三個形態——同名但**缺 `style:family`**（ADR-0060 §3.1.2）。
    #[test]
    fn adr0060_缺family的同名定義不再誤報() {
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                para_style("ORPHAN0"),
                family_less_style("ORPHAN0", "bold")
            ),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        let execution =
            execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &delete_op(), &control())
                .unwrap();
        assert_eq!(execution.metric.before, 1);
        assert_eq!(execution.metric.after, 0);
        verify_repair_postconditions(&delete_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .expect("缺 family 的同名定義不得使後置條件誤報");
    }

    /// `T5`：**偽造**「順手多刪一個缺 family 的同名定義」。
    ///
    /// 這是 ADR-0060 修訂 0「以空字串補 family」原案的反例：那個原案下兩個
    /// 缺 family 的同名定義仍共用一個鍵、互相覆蓋，多刪一個不留痕跡。
    /// **保留重數**才擋得住。
    #[test]
    fn adr0060_偽造的多刪缺family定義被攔下() {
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
        // 正確輸出只刪 paragraph/ORPHAN0；偽造輸出另刪掉第一個缺 family 的 NF。
        let forged = odt_content(
            &format!("{}{}", para_style("P1"), family_less_style("NF", "normal")),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        let error = verify_repair_postconditions(&delete_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &forged_delete_execution(forged, 1, 0), &control())
        .expect_err("多刪一個缺 family 的定義必須被攔下");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_DELETION_SET_MISMATCH"
        );
    }

    /// `T6`：同 `(family, name)` 重複的未引用定義被**正確全刪**時必須通過。
    ///
    /// 釘的是 ADR-0060 §3.1.1 的計數語意：`stats.autoContentStyles` 計的是
    /// **distinct key 數**，拿 multiset 的 entry 數去對它會把這一格翻成偽陽性。
    #[test]
    fn adr0060_同鍵重複的未引用定義正確全刪時通過() {
        let dup = |margin: &str| {
            format!(
                r#"<style:style style:name="DUP" style:family="paragraph"><style:paragraph-properties fo:margin-top="{margin}"/></style:style>"#
            )
        };
        let content = odt_content(
            &format!("{}{}{}", para_style("KEEP"), dup("2cm"), dup("3cm")),
            r#"<text:p text:style-name="KEEP">x</text:p>"#,
        );
        let execution =
            execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &delete_op(), &control())
                .unwrap();
        assert_eq!(execution.metric.before, 2);
        assert_eq!(execution.metric.after, 0);
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(
            !out.contains(r#"style:name="DUP""#),
            "兩個同鍵定義都該被刪掉"
        );
        verify_repair_postconditions(&delete_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .expect("輸出正確，交叉檢查不得因 multiset 的重數而誤報");
    }

    /// `T7`：`Q-3` 對**偽造的定義刪除**的辨識力（ADR-0060 頁首第 3 點的負控制）。
    #[test]
    fn adr0060_偽造的定義刪除使q3攔下() {
        let same = |name: &str| {
            format!(
                r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>"#
            )
        };
        let content = odt_content(
            &format!("{}{}", same("A1"), same("A2")),
            r#"<text:p text:style-name="A1">x</text:p><text:p text:style-name="A2">y</text:p>"#,
        );
        // 收斂只改引用、不動定義；偽造輸出額外刪掉一個定義。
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
        let error = verify_repair_postconditions(&converge_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .expect_err("收斂不得刪除定義");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_STYLE_MODIFIED"
        );
    }

    /// `S1`：`converge` 對跨 family 同名的**前置**處置不變（本 ADR 不動它）。
    #[test]
    fn adr0060_converge的跨family前置維持不變() {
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
            let error =
                measure_repair_metric(&op, &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control()).expect_err("第 8 款必須維持攔下");
            assert_eq!(
                error.diagnostic().code,
                "REPAIR_STYLE_NAME_FAMILY_COLLISION"
            );
        }
    }

    // ---- ADR-0032：收斂 ----

    // ==================================================================
    // ADR-0066 §3.2 第 9 款：閘門的行為鍵。
    //
    // **為什麼這些必須在 repo 內**：外部探針
    // （`<workspace>/2026-08-21-adr-0066-probes/k_fixtures.py`，43 份）
    // 覆蓋面更廣，但它**不在版控內**，故對 repo 而言不是回歸網。
    // 下列各鍵逐一對應該探針的一份 fixture，同名標註。
    // ==================================================================

    /// ADR-0066 的 fixture 用的 `content.xml`：可指定額外命名空間宣告。
    fn adr0066_content(extra_ns: &str, styles: &str, body: &str) -> Vec<u8> {
        const LOEXT: &str = "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0";
        const TABLE: &str = "urn:oasis:names:tc:opendocument:xmlns:table:1.0";
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:loext="{LOEXT}" xmlns:table="{TABLE}" {extra_ns}><office:automatic-styles>{styles}</office:automatic-styles><office:body><office:text>{body}</office:text></office:body></office:document-content>"#
        )
        .into_bytes()
    }

    fn adr0066_para(name: &str, margin: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="paragraph"><style:paragraph-properties fo:margin-top="{margin}"/></style:style>"#
        )
    }

    fn adr0066_text(name: &str, margin: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="text"><style:text-properties fo:margin-top="{margin}"/></style:style>"#
        )
    }

    /// 乾淨群（paragraph）：C／D 同指紋、皆有載體使用者 ⇒ metric before = 1。
    const ADR0066_CLEAN_BODY: &str =
        r#"<text:p text:style-name="C">c</text:p><text:p text:style-name="D">d</text:p>"#;

    fn adr0066_clean_styles() -> String {
        format!("{}{}", adr0066_para("C", "0cm"), adr0066_para("D", "0cm"))
    }

    /// 量測 `converge` 的來源側結果，回 `Ok(metric)` 或 `Err(公開碼)`。
    fn adr0066_measure(op: &RepairOperation, content: &[u8]) -> std::result::Result<u64, String> {
        measure_repair_metric(op, content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control())
            .map_err(|error| error.diagnostic().code.clone())
    }

    /// ADR-0066 §2.6 **封閉定理的承重前提**，釘成結構性質。
    ///
    /// 定理逐字依賴「閘門的條件一與 `duplicate_groups()` 的排除條件
    /// （`with_users.len() < 2`）是**同一個述詞**」。原本的承重是一段
    /// `sed -n '/fn duplicate_groups/,/^}/p' | grep with_users.len` ——
    /// 第五輪覆核 `S9` 指出那段指令**已經被本次重構打斷**
    /// （`duplicate_groups()` 現在是一行委派），而一段可以被重構打斷的
    /// `grep` 不足以承載一條定理。改為本測試：
    ///
    /// [`converge_candidates`] 對桶做**分割**——每個桶要嘛成群、要嘛落入
    /// `non_group_buckets`，兩者不重不漏。閘門只讀後者，
    /// 故「閘門只可能在非群桶上觸發」不是兩處程式碼碰巧一致，是型別上的事實。
    #[test]
    fn adr0066_候選桶被分割為群與非群兩塊且不重不漏() {
        // 一個群（C／D 皆有使用者）、一個非群桶（A／B 無使用者）、
        // 一個單成員桶（E，不入任何一邊）。
        let content = adr0066_content(
            "",
            &format!(
                "{}{}{}{}",
                adr0066_para("A", "1cm"),
                adr0066_para("B", "1cm"),
                adr0066_clean_styles(),
                adr0066_para("E", "2cm")
            ),
            &format!(r#"{ADR0066_CLEAN_BODY}<text:p text:style-name="E">e</text:p>"#),
        );
        let (xot, document) = parse(&content, &control()).unwrap();
        let family = StyleFamily::Paragraph;
        let buckets = fingerprint_buckets(&xot, document, family);
        let candidates = converge_candidates(&xot, document, family);

        assert_eq!(buckets.len(), 2, "A/B 與 C/D 兩個桶；E 是單成員不成桶");
        assert_eq!(candidates.groups.len(), 1);
        assert_eq!(candidates.non_group_buckets.len(), 1);
        assert_eq!(
            candidates.groups.len() + candidates.non_group_buckets.len(),
            buckets.len(),
            "分割必須不重不漏"
        );

        let grouped: BTreeSet<&String> = candidates
            .groups
            .iter()
            .flat_map(|g| g.members.iter())
            .collect();
        let ungrouped: BTreeSet<&String> = candidates.non_group_buckets.iter().flatten().collect();
        assert!(
            grouped.is_disjoint(&ungrouped),
            "同一個名稱不得同時在群與非群桶內"
        );

        // 分流依據**就是**條件一：`with_users < 2` ⇔ 落入 non_group_buckets。
        let users = visible_users(&xot, document, family);
        for members in &candidates.non_group_buckets {
            let with_users = members
                .iter()
                .filter(|name| users.get(*name).copied().unwrap_or(0) > 0)
                .count();
            assert!(with_users < 2, "非群桶必然滿足閘門條件一");
        }
        for group in &candidates.groups {
            let with_users = group
                .members
                .iter()
                .filter(|name| users.get(*name).copied().unwrap_or(0) > 0)
                .count();
            assert!(with_users >= 2, "群必然不滿足閘門條件一");
        }
    }

    /// `K0-VISIBLE`（正控制）＋ `K1-HIDDEN-ONLY`（落差本體）。
    ///
    /// `K1` 今天回 `REPAIR_METRIC_NOT_IMPROVED`——那個碼的「無病灶」讀法為假。
    /// 第 9 款把它換成 `REPAIR_REFERENCE_OUTSIDE_PROJECTION`。
    /// **沒有 `K0`，`K1` 的拒絕可能只是「這條路整條都拒」。**
    #[test]
    fn adr0066_第9款把hidden_only桶的沉默換成明確拒絕() {
        let visible = adr0066_content(
            "",
            &format!("{}{}", adr0066_para("A", "0cm"), adr0066_para("B", "0cm")),
            r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#,
        );
        assert_eq!(
            adr0066_measure(&converge_op(), &visible),
            Ok(1),
            "K0 正控制"
        );

        let hidden = adr0066_content(
            "",
            &format!("{}{}", adr0066_para("A", "0cm"), adr0066_para("B", "0cm")),
            r#"<text:p loext:marker-style-name="A">a</text:p><text:p loext:marker-style-name="B">b</text:p>"#,
        );
        assert_eq!(
            adr0066_measure(&converge_op(), &hidden),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned()),
            "K1：沉默必須被消滅"
        );
    }

    /// `K3-MIXED`：**升 v3 的全部承重**——今天 `success` 1→0，落地後整份被拒。
    ///
    /// 乾淨群 P1／P2 ＋ hidden-only 桶 A／B。第 9 款必須置於
    /// `in_group.is_empty()` 早退**之前**，否則本鍵不會紅（變異 `T8`）。
    #[test]
    fn adr0066_乾淨群與中毒桶並存時整份被拒() {
        let mixed = adr0066_content(
            "",
            &format!(
                "{}{}{}{}",
                adr0066_para("P1", "0cm"),
                adr0066_para("P2", "0cm"),
                adr0066_para("A", "1cm"),
                adr0066_para("B", "1cm")
            ),
            concat!(
                r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P2">b</text:p>"#,
                r#"<text:p loext:marker-style-name="A">c</text:p>"#,
                r#"<text:p loext:marker-style-name="B">d</text:p>"#
            ),
        );
        assert_eq!(
            adr0066_measure(&converge_op(), &mixed),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned())
        );
    }

    /// 精確度鍵。**兩根都要**（ADR-0066 §5.2）：
    ///
    /// * `K10-NOTAREF-ONLY`：`table:table@table:name` 屬 `NotAReference`，
    ///   不在閘門域 ⇒ 不得觸發；
    /// * `K13`（探針的 `R13-TABLECELL-PHANTOM`）：`table:table-cell@table:style-name`
    ///   是 **`NodeRef`** 而非 `NotAReference`，其 family 為 `table-cell`
    ///   ⇒ 由 §3.2.4 過濾掉。`K10` 對這一列給的是**假保證**，故不能只有它。
    #[test]
    fn adr0066_閘門不對不可指涉的位置觸發() {
        let not_a_reference = adr0066_content(
            "",
            &format!("{}{}", adr0066_para("A", "0cm"), adr0066_para("B", "0cm")),
            concat!(
                r#"<text:p>x</text:p>"#,
                r#"<table:table table:name="A"><table:table-row><table:table-cell><text:p>c</text:p></table:table-cell></table:table-row></table:table>"#,
                r#"<table:table table:name="B"><table:table-row><table:table-cell><text:p>d</text:p></table:table-cell></table:table-row></table:table>"#
            ),
        );
        assert_eq!(
            adr0066_measure(&converge_op(), &not_a_reference),
            Ok(0),
            "K10：NotAReference 不得使閘門觸發（metric 0 ⇒ 由 engine 判 NOT_IMPROVED）"
        );

        let cross_family = adr0066_content(
            "",
            &format!(
                "{}{}{}",
                adr0066_para("A", "1cm"),
                adr0066_para("B", "1cm"),
                adr0066_clean_styles()
            ),
            &format!(
                "{ADR0066_CLEAN_BODY}{}",
                concat!(
                    r#"<table:table table:name="Tbl"><table:table-row>"#,
                    r#"<table:table-cell table:style-name="A"><text:p>x</text:p></table:table-cell>"#,
                    r#"<table:table-cell table:style-name="B"><text:p>y</text:p></table:table-cell>"#,
                    r#"</table:table-row></table:table>"#
                )
            ),
        );
        assert_eq!(
            adr0066_measure(&converge_op(), &cross_family),
            Ok(1),
            "K13：table-cell family 的 NodeRef 位置不可指涉 paragraph ⇒ 必須被 §3.2.4 過濾"
        );
    }

    /// 取值軸的兩根鍵（§3.2.1）。
    ///
    /// * `K11-TOKEN-PHANTOM`：`text:style-name="A B"` 依釘選 schema 是**一個**
    ///   （不合規的）名稱 ⇒ 閘門取整值 ⇒ 命不中 A／B ⇒ 仍接受。
    ///   「整值 ∪ token」的變異（`T9`）會使本鍵紅——那是修訂 2 被否證的規則。
    /// * `K12-CLASS-NAMES`：`text:class-names` 是表中唯一的 `styleNameRefs`
    ///   型屬性 ⇒ 切 token ⇒ 命中。「一律整值」的變異（`T10`）會使本鍵紅。
    #[test]
    fn adr0066_值的形狀逐屬性依schema型別() {
        let phantom = adr0066_content(
            "",
            &format!(
                "{}{}{}",
                adr0066_para("A", "1cm"),
                adr0066_para("B", "1cm"),
                adr0066_clean_styles()
            ),
            &format!(r#"<text:p text:style-name="A B">phantom</text:p>{ADR0066_CLEAN_BODY}"#),
        );
        assert_eq!(
            adr0066_measure(&converge_op(), &phantom),
            Ok(1),
            "K11：單值位置不得切 token"
        );

        let class_names = adr0066_content(
            "",
            &format!(
                "{}{}",
                adr0066_para("P42", "0cm"),
                adr0066_para("P43", "0cm")
            ),
            r#"<text:p text:class-names="P42 P43">x</text:p>"#,
        );
        assert_eq!(
            adr0066_measure(&converge_op(), &class_names),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned()),
            "K12：styleNameRefs 型必須切 token"
        );
    }

    /// `R1-SPACE-NAME-HIDDEN`：**§3.2.3「只在來源側求值」的唯一見證**。
    ///
    /// 群 {"A B", "C D"}（皆有載體使用者）⇒ 來源側閘門條件一不成立。
    /// 但**收斂之後** "C D" 的載體使用者歸零，而
    /// `loext:marker-style-name="C D"`（整值命中）＋ "A B"（載體命中）＝ 2
    /// ⇒ 若閘門對引擎產出求值（變異 `T12`），本鍵翻成拒絕。
    ///
    /// 第 7 款不攔它：該款 `split_whitespace()` 後比 token，得 {"C","D"}，
    /// 都不等於含空白的群成員名。
    #[test]
    fn adr0066_第9款不對引擎自己的產出求值() {
        let content = adr0066_content(
            "",
            &format!(
                "{}{}",
                adr0066_para("A B", "0cm"),
                adr0066_para("C D", "0cm")
            ),
            concat!(
                r#"<text:p text:style-name="A B">a</text:p>"#,
                r#"<text:p text:style-name="C D">b</text:p>"#,
                r#"<text:p loext:marker-style-name="C D">c</text:p>"#
            ),
        );
        assert_eq!(
            adr0066_measure(&converge_op(), &content),
            Ok(1),
            "來源側必須接受"
        );

        let execution =
            execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &converge_op(), &control())
                .expect("執行必須成功——`after` 量測不得對產出行使第 9 款");
        assert_eq!((execution.metric.before, execution.metric.after), (1, 0));

        // 反向釘死：對**產出**求值時閘門確實會觸發 ⇒ 上面那一步不是空真。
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
            "把產出當來源餵回去確實會被閘門攔——故 MetricSide 的分辨是承重的"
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
            "產出側不得行使第 9 款"
        );
    }

    /// `text` family 的承重鍵與負控制。
    ///
    /// 真實 corpus 上 `loext:marker-style-name` **9,946／9,946 指 `text` family**
    /// （ADR-0066 §1.2），故 `K1` 形態在真實文件裡只在這個 family 成立。
    /// 沒有負控制，就無法分辨「閘門正確觸發」與「text family 整條路都拒」。
    #[test]
    fn adr0066_text_family同樣行使閘門且有負控制() {
        let poisoned = adr0066_content(
            "",
            &format!(
                "{}{}{}{}",
                adr0066_text("T1", "1cm"),
                adr0066_text("T2", "1cm"),
                adr0066_text("T8", "0cm"),
                adr0066_text("T9", "0cm")
            ),
            concat!(
                r#"<text:p><text:span text:style-name="T8">c</text:span><text:span text:style-name="T9">d</text:span></text:p>"#,
                r#"<text:p loext:marker-style-name="T1">a</text:p>"#,
                r#"<text:p loext:marker-style-name="T2">b</text:p>"#
            ),
        );
        assert_eq!(
            adr0066_measure(&converge_text_op(), &poisoned),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned())
        );

        let control_only_clean = adr0066_content(
            "",
            &format!("{}{}", adr0066_text("T8", "0cm"), adr0066_text("T9", "0cm")),
            r#"<text:p><text:span text:style-name="T8">c</text:span><text:span text:style-name="T9">d</text:span></text:p>"#,
        );
        assert_eq!(
            adr0066_measure(&converge_text_op(), &control_only_clean),
            Ok(1),
            "負控制：text family 的乾淨群仍須被收斂"
        );

        // family 對偶：對 text 目標而言，`text:p@text:style-name`（NodeRef，
        // family `paragraph`）不可指涉 ⇒ 被 §3.2.4 過濾 ⇒ 仍接受。
        // 這是 `R2-SPAN-CROSSFAMILY` 的鏡像，兩者一起釘住過濾**兩個方向**都對。
        let cross = adr0066_content(
            "",
            &format!(
                "{}{}{}{}",
                adr0066_text("A", "1cm"),
                adr0066_text("B", "1cm"),
                adr0066_text("C", "0cm"),
                adr0066_text("D", "0cm")
            ),
            concat!(
                r#"<text:p><text:span text:style-name="A">a</text:span></text:p>"#,
                r#"<text:p text:style-name="B">b</text:p>"#,
                r#"<text:p><text:span text:style-name="C">c</text:span><text:span text:style-name="D">d</text:span></text:p>"#
            ),
        );
        assert_eq!(adr0066_measure(&converge_text_op(), &cross), Ok(1));
    }

    /// **閘門的域是全部非群桶，不是群成員**（ADR-0066 `S4`）——
    /// 第五輪覆核 `M2` 的兩對致命對照，收進 repo 以免退化。
    ///
    /// `R14`：`table:covered-table-cell@table:style-name` 的**被指涉 family
    /// 與 `R13` 相同（`table-cell`）**，但它在 ADR-0035 §2.5 是 `KnownUnread`
    /// ⇒ 無 family 標註 ⇒ fail-closed 計入 ⇒ **拒**，而 `R13` 接受。
    /// `R19`：`text:span@text:class-names` 與 `R2` **同一個元素、同樣指涉
    /// `text`**，但走 `KnownUnread` ⇒ **拒**，而 `R2` 接受。
    ///
    /// ⇒ §3.2.4 的過濾力是 **ADR-0035 分類軸（投影讀不讀）的副產品**，
    /// 不是 ODF 語意（被指涉哪個 family）的函數。本測試把這件事釘成事實，
    /// 使它不能被誤讀為「跨 family 的幽靈引用都已排除」。
    #[test]
    fn adr0066_過濾力來自分類軸而非odf語意() {
        let styles = format!(
            "{}{}{}",
            adr0066_para("A", "1cm"),
            adr0066_para("B", "1cm"),
            adr0066_clean_styles()
        );

        // R14：covered cell（KnownUnread，同樣是 table-cell family）⇒ 拒。
        let covered = adr0066_content(
            "",
            &styles,
            &format!(
                "{ADR0066_CLEAN_BODY}{}",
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
            adr0066_measure(&converge_op(), &covered),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned()),
            "R14：與 R13 同 family 卻不同分類 ⇒ 不同結果"
        );

        // R14-CONTROL：同形狀但只命中 1 個成員 ⇒ 條件二 < 2 ⇒ 仍接受。
        let covered_control = adr0066_content(
            "",
            &styles,
            &format!(
                "{ADR0066_CLEAN_BODY}{}",
                concat!(
                    r#"<table:table table:name="Tbl"><table:table-row>"#,
                    r#"<table:table-cell><text:p>x</text:p></table:table-cell>"#,
                    r#"<table:covered-table-cell table:style-name="A"/>"#,
                    r#"</table:table-row></table:table>"#
                )
            ),
        );
        assert_eq!(
            adr0066_measure(&converge_op(), &covered_control),
            Ok(1),
            "負控制：命中 1 個成員不得觸發"
        );

        // R19：span 的 class-names（KnownUnread ＋ 清單臂）⇒ 拒，
        // 而同一元素的 text:style-name（NodeRef，family text）⇒ 接受。
        let span_class = adr0066_content(
            "",
            &styles,
            &format!(
                r#"{ADR0066_CLEAN_BODY}<text:p><text:span text:class-names="A B">z</text:span></text:p>"#
            ),
        );
        assert_eq!(
            adr0066_measure(&converge_op(), &span_class),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned()),
            "R19：與 R2 同元素同 family 卻不同分類 ⇒ 不同結果"
        );
        let span_noderef = adr0066_content(
            "",
            &styles,
            &format!(
                r#"<text:p text:style-name="A">a</text:p><text:p><text:span text:style-name="B">b</text:span></text:p>{ADR0066_CLEAN_BODY}"#
            ),
        );
        assert_eq!(
            adr0066_measure(&converge_op(), &span_noderef),
            Ok(1),
            "R2：span 的 text:style-name 指涉 text family ⇒ 被過濾"
        );
    }

    /// **第六個否證構造**（第六輪覆核 `M1`／`M2`）：**載體列在混合命中下確實承重**。
    ///
    /// ADR-0066 修訂 6 照抄自裁決的一句「`NodeRef` 同 family 的列就是條件一的
    /// 載體，命中即成可見使用者，**無法**在 `c1 < 2 ∧ c2 ≥ 2` 下承重」——**為假**。
    ///
    /// `c1` 數「有載體使用者的**成員**數」、`c2` 數「被命中的**成員**數」：
    ///
    /// * 兩個成員都被載體列命中 ⇒ `c1 = 2` ⇒ 成群 ⇒ 閘門不觸發
    ///   （裁決考慮的就是這個形態，在該形態上它是對的）；
    /// * **一個**載體命中 ＋ **一個**非載體命中 ⇒ `c1 = 1 < 2`、`c2 = 2`
    ///   ⇒ **觸發**，且該載體列承重——拿掉它 `c2` 掉到 1。
    ///
    /// `text:h@text:style-name` 在第六輪之前的探針裡**一根 fixture 都沒行使到**
    /// （整份探針零個 `<text:h>`）。這正是修訂 7 把逐列覆蓋改為
    /// **機械全枚舉**（`witness_generator.py`，70 格）的理由：手挑的鍵集
    /// 看不見自己漏了什麼。
    #[test]
    fn adr0066_載體列在混合命中下確實承重() {
        let styles = format!(
            "{}{}{}",
            adr0066_para("A", "1cm"),
            adr0066_para("B", "1cm"),
            adr0066_clean_styles()
        );
        let section =
            r#"<text:section text:name="S1" text:style-name="B"><text:p>s</text:p></text:section>"#;

        // 混合命中：A 由載體 `text:h` 命中（c1 = 1）、B 由 `text:section` 命中。
        let mixed = adr0066_content(
            "",
            &styles,
            &format!(r#"{ADR0066_CLEAN_BODY}<text:h text:style-name="A">a</text:h>{section}"#),
        );
        assert_eq!(
            adr0066_measure(&converge_op(), &mixed),
            Err("REPAIR_REFERENCE_OUTSIDE_PROJECTION".to_owned()),
            "載體列在此承重——它不是不可承重"
        );

        // 負控制一：**唯一變數**是拿掉載體那一擊 ⇒ c2 = 1 ⇒ 不觸發。
        // 沒有它，上面的拒絕可能只是 `text:section` 造成的。
        let without_carrier =
            adr0066_content("", &styles, &format!("{ADR0066_CLEAN_BODY}{section}"));
        assert_eq!(adr0066_measure(&converge_op(), &without_carrier), Ok(1));

        // 負控制二：兩擊都在載體 ⇒ c1 = 2 ⇒ 成群 ⇒ 不觸發。
        // **這一份證明裁決那句話在它考慮的形態上是對的**——錯的是它的推廣。
        let both_on_carrier = adr0066_content(
            "",
            &styles,
            &format!(
                r#"{ADR0066_CLEAN_BODY}<text:h text:style-name="A">a</text:h><text:h text:style-name="B">b</text:h>"#
            ),
        );
        assert_eq!(adr0066_measure(&converge_op(), &both_on_carrier), Ok(2));

        // `text` family 對偶：`text:span` 是該 family 的載體列。
        let text_mixed = adr0066_content(
            "",
            &format!(
                "{}{}{}{}",
                adr0066_text("A", "1cm"),
                adr0066_text("B", "1cm"),
                adr0066_text("C", "0cm"),
                adr0066_text("D", "0cm")
            ),
            concat!(
                r#"<text:p><text:span text:style-name="C">c</text:span><text:span text:style-name="D">d</text:span></text:p>"#,
                r#"<text:p><text:span text:style-name="A">a</text:span></text:p>"#,
                r#"<text:p loext:marker-style-name="B">b</text:p>"#
            ),
        );
        assert_eq!(
            adr0066_measure(&converge_text_op(), &text_mixed),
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
    fn adr0032_重複群的使用者收斂到canonical且定義不動() {
        // P1／P2／P3 逐 byte 相同（僅名稱不同），三者皆有使用者。
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                para_style("P2"),
                para_style("P3")
            ),
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P2">b</text:p><text:p text:style-name="P3">c</text:p>"#,
        );
        // 度量＝指向非 canonical（P2、P3）的引用數。
        assert_eq!(
            measure_repair_metric(&converge_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control()).unwrap(),
            2
        );
        let execution =
            execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &converge_op(), &control())
                .unwrap();
        assert_eq!((execution.metric.before, execution.metric.after), (2, 0));
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        // 使用者全部指向 canonical（byte 序最小者 P1）。
        assert_eq!(out.matches(r#"text:style-name="P1""#).count(), 3);
        assert!(!out.contains(r#"text:style-name="P2""#));
        assert!(!out.contains(r#"text:style-name="P3""#));
        // Q-3：三個定義**都還在**（收斂不刪除，故文件不會變小）。
        for name in ["P1", "P2", "P3"] {
            assert!(
                out.contains(&format!(r#"style:name="{name}""#)),
                "定義 {name} 不得被刪除"
            );
        }
        verify_repair_postconditions(&converge_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .unwrap();
    }

    #[test]
    fn adr0032_只有一個成員有使用者的群不納入() {
        // P1 有使用者、ORPHAN 無——這是刪除的範圍（ADR-0030），不是收斂的。
        let content = odt_content(
            &format!("{}{}", para_style("P1"), para_style("ORPHAN")),
            r#"<text:p text:style-name="P1">a</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(&converge_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control()).unwrap(),
            0
        );
    }

    #[test]
    fn adr0032_text_family同樣可收斂() {
        let content = odt_content(
            &format!("{}{}", text_style("T1"), text_style("T2")),
            r#"<text:p><text:span text:style-name="T1">a</text:span><text:span text:style-name="T2">b</text:span></text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(&converge_text_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control()).unwrap(),
            1
        );
        let execution =
            execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &converge_text_op(), &control())
                .unwrap();
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert_eq!(out.matches(r#"text:style-name="T1""#).count(), 2);
        verify_repair_postconditions(&converge_text_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .unwrap();
    }

    #[test]
    fn adr0032_前置條件各自成立() {
        // 第 7 款：群成員被投影讀不到的屬性引用。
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
            measure_repair_metric(&converge_op(), &invisible, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control())
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_REFERENCE_OUTSIDE_PROJECTION"
        );

        // 第 8 款：跨 family 名稱碰撞（paragraph 與 text 各有一個 T1）。
        let collision = odt_content(
            &format!(
                r#"{}<style:style style:name="T1" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>{}"#,
                text_style("T1"),
                para_style("P1")
            ),
            r#"<text:p text:style-name="P1">a</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(&converge_op(), &collision, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control())
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_STYLE_NAME_FAMILY_COLLISION"
        );

        // 第 3 款：群成員帶 style:map。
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
            measure_repair_metric(&converge_op(), &mapped, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control())
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_CONDITIONAL_STYLE_UNSUPPORTED"
        );

        // 第 4 款：群成員的 parent 指向另一個 automatic style。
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
            measure_repair_metric(&converge_op(), &chained, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control())
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED"
        );
    }

    /// ADR-0050 §3.1：`converge` 的 document family 前置，與 `delete` 同形。
    ///
    /// 少了這一項時，非 text 文件會走完前置（重複群為空 ⇒ 早退），跑到後置條件
    /// 才因投影拒絕 family 而失敗，得到 `REPAIR_POSTCONDITION_PROJECTION_FAILED`
    /// ——同一個事實（文件不是 text）在兩個操作上走兩條路。
    fn delete_table_cell_op() -> RepairOperation {
        RepairOperation::DeleteUnusedAutomaticStyles {
            style_family: StyleFamily::TableCell,
        }
    }

    /// ADR-0098 §2.5 (C)，進入點 1：`measure_repair_metric` 對 `table-cell` **受理**
    /// （ADR-0097 之拒絕見證翻面；紅案：把 `check_delete_preconditions()` 之拒絕臂加回）。
    #[test]
    fn adr0098_delete對table_cell於measure進入點受理() {
        let content = odt_content(&para_style("P1"), r#"<text:p text:style-name="P1"/>"#);
        let count = measure_repair_metric(&delete_table_cell_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control())
            .expect("delete × table-cell is accepted at the measure entry point (ADR-0098 §2.5)");
        assert_eq!(count, 0, "no table-cell definition in this document");
    }

    /// ADR-0098 §2.5 (C)，進入點 2：`execute_repair_operation` 對 `table-cell` **受理**。
    #[test]
    fn adr0098_delete對table_cell於execute進入點受理() {
        let content = odt_content(&para_style("P1"), r#"<text:p text:style-name="P1"/>"#);
        let execution = execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &delete_table_cell_op(), &control())
            .expect("delete × table-cell is accepted at the execute entry point (ADR-0098 §2.5)");
        assert_eq!((execution.metric.before, execution.metric.after), (0, 0));
    }

    /// ADR-0098 §2.5 (C)，進入點 3：`verify_repair_postconditions` 對 `table-cell` **受理**——
    /// 餵一份「什麼都沒改」的執行結果，五道後置條件皆須成立而非被圍欄擋下。
    #[test]
    fn adr0098_delete對table_cell於verify進入點受理() {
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
        verify_repair_postconditions(&op, &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
            .expect("delete × table-cell reaches and passes the postconditions on an unchanged output (ADR-0098 §2.5)");
    }

    // ---- ADR-0098 §2.6 第 14／15／16 列：故意違反，注入選取（ADR-0065 §5.2.1），detail 形即指認 ----

    /// 三個 `table-cell` 定義：`A` 被 `table:table-cell` 引用、`B` 無引用、`C` 只被
    /// `table:covered-table-cell` 引用；另有 `table` family 之 `Tbl` 使投影可建。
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

    fn adr0098_print_detail(row: u32, error: &PackageError) {
        let diagnostic = error.diagnostic();
        let detail = diagnostic
            .detail
            .as_ref()
            .map(|d| format!("{:?}", d))
            .unwrap_or_else(|| "null".to_owned());
        println!(
            "ADR0098-DETAIL {{\"row\": {row}, \"code\": \"{}\", \"detail\": {detail}}}",
            diagnostic.code
        );
    }

    /// 第 14 列：注入之選取含被 `table:table-cell` 引用之 `A` ⇒ `P-1` 先於 `P-2` 攔下，
    /// `REPAIR_POSTCONDITION_DANGLING_REFERENCE` 且 detail **缺席**（`P-1` 臂以 `repair_error()` 發出）。
    #[test]
    fn adr0098_row14_注入刪除被cell引用者由P1攔下且無detail() {
        let full = format!("{}{}{}{}", table_style(), cell_style("A", "0.1cm"), cell_style("B", "0.2cm"), cell_style("C", "0.3cm"));
        let sabotaged = format!("{}{}", table_style(), cell_style("C", "0.3cm")); // A 與 B 皆被刪
        let error = verify_delete_postconditions_with_selection(
            &odt_table_cell_content(&full),
            &minimal_styles(),
            &odt_table_cell_content(&sabotaged),
            StyleFamily::TableCell,
            &control(),
            adr0065_select_named(&["A", "B"]),
        )
        .unwrap_err();
        adr0098_print_detail(14, &error);
        assert_eq!(error.diagnostic().code, "REPAIR_POSTCONDITION_DANGLING_REFERENCE");
        assert!(error.diagnostic().detail.is_none(), "P-1 emits no detail; a detail means P-5 answered instead");
    }

    /// 第 15 列：正確刪除孤兒 `B`，但保留之 `A` 被竄改（插入註解——投影看不見、帳本看得見）
    /// ⇒ `P-3` 攔下，`REPAIR_POSTCONDITION_STYLE_MODIFIED`。
    #[test]
    fn adr0098_row15_保留定義被竄改由P3攔下() {
        let full = format!("{}{}{}{}", table_style(), cell_style("A", "0.1cm"), cell_style("B", "0.2cm"), cell_style("C", "0.3cm"));
        let tampered_a = r#"<style:style style:name="A" style:family="table-cell"><!-- tampered --><style:table-cell-properties fo:padding="0.1cm"/></style:style>"#;
        let sabotaged = format!("{}{}{}", table_style(), tampered_a, cell_style("C", "0.3cm"));
        let error = verify_delete_postconditions(
            &odt_table_cell_content(&full),
            &minimal_styles(),
            &odt_table_cell_content(&sabotaged),
            StyleFamily::TableCell,
            &control(),
        )
        .unwrap_err();
        adr0098_print_detail(15, &error);
        assert_eq!(error.diagnostic().code, "REPAIR_POSTCONDITION_STYLE_MODIFIED");
    }

    /// 第 16 列：注入之選取含**只**被 `table:covered-table-cell` 引用之 `C`（token 掃描本會保住它）
    /// ⇒ `P-1`／`P-2` 對 covered cell 盲、`P-3`／`P-4` 因選取被注入而過，**`P-5`** 於輸出樹攔下，
    /// detail 為 locator 形 `C@<table ns>:covered-table-cell@<table ns>:style-name`。
    #[test]
    fn adr0098_row16_注入刪除covered_cell獨佔者由P5攔下且detail為locator() {
        let full = format!("{}{}{}{}", table_style(), cell_style("A", "0.1cm"), cell_style("B", "0.2cm"), cell_style("C", "0.3cm"));
        let sabotaged = format!("{}{}", table_style(), cell_style("A", "0.1cm")); // B（真孤兒）與 C 皆被刪
        let error = verify_delete_postconditions_with_selection(
            &odt_table_cell_content(&full),
            &minimal_styles(),
            &odt_table_cell_content(&sabotaged),
            StyleFamily::TableCell,
            &control(),
            adr0065_select_named(&["B", "C"]),
        )
        .unwrap_err();
        adr0098_print_detail(16, &error);
        assert_eq!(error.diagnostic().code, "REPAIR_POSTCONDITION_DANGLING_REFERENCE");
        let detail = error.diagnostic().detail.clone().expect("P-5 carries the locator");
        assert_eq!(detail, format!("C@{TABLE_NAMESPACE}:covered-table-cell@{TABLE_NAMESPACE}:style-name"));
    }

    #[test]
    fn adr0050_converge對非text文件在前置階段即拒絕() {
        let styles = minimal_styles();
        let spreadsheet = format!(
            r#"<?xml version="1.0"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}"><office:body><office:spreadsheet/></office:body></office:document-content>"#
        );
        for op in [converge_op(), converge_text_op()] {
            assert_eq!(
                measure_repair_metric(&op, spreadsheet.as_bytes(), &minimal_styles(), &crate::package_update::ExtraParts::default(), &control())
                    .unwrap_err()
                    .diagnostic()
                    .code,
                "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED"
            );
            assert_eq!(
                execute_repair_operation(spreadsheet.as_bytes(), &styles, &crate::package_update::ExtraParts::default(), &op, &control())
                    .unwrap_err()
                    .diagnostic()
                    .code,
                "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED",
                "拒絕必須發生在前置，不是後置條件"
            );
        }
    }

    #[test]
    fn adr0032_q5攔下q1至q4都放行的錯誤收斂目標() {
        // P1／P2／P3 完全相同、皆有使用者；canonical 為 P1。
        // 偽造的執行把 P3 的使用者改成 **P2**（同群但非 canonical）。
        // Q-1（無懸空）／Q-2（computed 相同，因三者 byte 等價）／Q-3（定義未動）／
        // Q-4（改的確實是載體的 text:style-name 且舊值是群成員）**全部放行**，
        // 只有 Q-5 攔得住——這正是 ADR-0032 §4 gate 3 要求的路徑。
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
        let error = verify_repair_postconditions(&converge_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .unwrap_err();
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_MISMATCH"
        );
    }

    #[test]
    fn adr0032_q3攔下對樣式定義的改動() {
        let content = odt_content(
            &format!("{}{}", para_style("P1"), para_style("P2")),
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P2">b</text:p>"#,
        );
        // 收斂正確，但順手改了 P2 的定義——Q-3 必須攔下。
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
            verify_repair_postconditions(&converge_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
            .unwrap_err()
            .diagnostic()
            .code,
            "REPAIR_POSTCONDITION_STYLE_MODIFIED"
        );
    }

    #[test]
    fn adr0032_q4攔下非目標節點的改寫() {
        // KEEP 的內容與 P1／P2 **不同**，故不屬於任何重複群。
        let keep = r#"<style:style style:name="KEEP" style:family="paragraph"><style:paragraph-properties fo:margin-top="7cm"/></style:style>"#;
        let content = odt_content(
            &format!("{}{}{}", para_style("P1"), para_style("P2"), keep),
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P2">b</text:p><text:p text:style-name="KEEP">c</text:p>"#,
        );
        // 收斂正確，但額外把不屬於任何群的 KEEP 改掉——Q-4 必須攔下。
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
            verify_repair_postconditions(&converge_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
            .unwrap_err()
            .diagnostic()
            .code,
            "REPAIR_POSTCONDITION_UNEXPECTED_REWRITE"
        );
    }

    #[test]
    fn adr0032_收斂與刪除可串接成縮小管線() {
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                para_style("P2"),
                para_style("P3")
            ),
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P2">b</text:p><text:p text:style-name="P3">c</text:p>"#,
        );
        // 第一步：收斂——P2／P3 失去使用者，但定義仍在。
        let converged =
            execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &converge_op(), &control())
                .unwrap();
        let after_converge = converged.rewritten[0].1.clone();
        assert_eq!(
            measure_repair_metric(&delete_op(), &after_converge, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control()).unwrap(),
            2,
            "收斂製造出兩個孤兒"
        );
        // 第二步：刪除——孤兒被移除。
        let deleted =
            execute_repair_operation(&after_converge, &minimal_styles(), &crate::package_update::ExtraParts::default(), &delete_op(), &control())
                .unwrap();
        let out = String::from_utf8(deleted.rewritten[0].1.clone()).unwrap();
        assert!(out.contains(r#"style:name="P1""#));
        assert!(!out.contains(r#"style:name="P2""#) && !out.contains(r#"style:name="P3""#));
        assert!(
            deleted.rewritten[0].1.len() < content.len(),
            "兩步之後文件才真的變小"
        );
        verify_repair_postconditions(&delete_op(), &after_converge, &minimal_styles(), &crate::package_update::ExtraParts::default(), &deleted, &control())
        .unwrap();
    }

    #[test]
    fn adr0032_gate7_投影對不可見引用是盲的() {
        // ADR-0032 §4 gate 7 的回歸釘子：證明 §2.4 第 7 款**不是冗餘**。
        //
        // 構造：P2 同時被一個可見引用（text:p 的 text:style-name）與一個
        // **不可見**引用（loext:marker-style-name）指向。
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
        // 「只改寫投影可見的引用」的輸出——不可見的那個仍指向 P2。
        let partial = with_loext(
            r#"<text:p text:style-name="P1">a</text:p><text:p text:style-name="P1" loext:marker-style-name="P2">b</text:p>"#,
        );

        // 承重斷言：`Q-1`／`Q-2` 對這個部分收斂**完全放行**——投影讀不到
        // `loext:marker-style-name`，所以「沒有東西被檢查」。
        let before = projection_of_source(&content, &minimal_styles(), &control()).unwrap();
        let after = projection_of_rewritten(&partial, &minimal_styles(), &control()).unwrap();
        assert_eq!(
            before.stats.unresolved_style_refs, after.stats.unresolved_style_refs,
            "Q-1 放行"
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
        assert_eq!(values(&before.nodes), values(&after.nodes), "Q-2 放行");

        // 因此保護必須來自前置條件，而它確實擋下了。
        assert_eq!(
            measure_repair_metric(&converge_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control())
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_REFERENCE_OUTSIDE_PROJECTION",
            "§2.4 第 7 款是這個範圍內唯一的保護，不得以「Q-2 有把關」為由移除"
        );
    }

    // ---- ADR-0033：family 圍欄擴為 paragraph | text ----

    #[test]
    fn adr0033_text_family的孤兒被刪而被引用者保留() {
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                text_style("T1"),
                text_style("TORPHAN")
            ),
            r#"<text:p text:style-name="P1"><text:span text:style-name="T1">x</text:span></text:p>"#,
        );
        // paragraph family 視角：P1 被引用，零可刪——證明 family 確實限縮候選集合。
        assert_eq!(
            measure_repair_metric(&delete_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control()).unwrap(),
            0
        );
        // text family 視角：TORPHAN 可刪。
        assert_eq!(
            measure_repair_metric(&delete_text_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control()).unwrap(),
            1
        );
        let execution =
            execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &delete_text_op(), &control())
                .unwrap();
        assert_eq!((execution.metric.before, execution.metric.after), (1, 0));
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(out.contains(r#"style:name="T1""#));
        assert!(out.contains(r#"style:name="P1""#), "他 family 不得被波及");
        assert!(!out.contains("TORPHAN"));
        verify_repair_postconditions(&delete_text_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .unwrap();
    }

    #[test]
    fn adr0033_度量名稱為family中立() {
        assert_eq!(delete_op().metric_name(), "unreferencedAutomaticStyles");
        assert_eq!(
            delete_text_op().metric_name(),
            "unreferencedAutomaticStyles"
        );
        // ADR-0070 §4：帳本擴域使接受面擴張 ⇒ v3。
        // ADR-0075：family 判準改繫於 `office:body` 直接子節點 ⇒ 接受面收縮 ⇒ v4。
        // ADR-0082 §2.3：分類表補成 part 對稱使投影閘門放行 ⇒ 接受面擴張 ⇒ v5。
        // ADR-0083 §2.4：分類表補至 172 列 ⇒ 接受面再擴張 ⇒ v6。
        // ADR-0089 §2.3：header 分類放寬（deflate level hint）⇒ 接受面擴張 ⇒ v7。
        // ADR-0090 §2.5：版本路由改依 odfvalidator ⇒ 接受面擴張 ⇒ v8。
        // ADR-0098 §2.5：受理 table-cell family ⇒ 接受面擴張 ⇒ v9。
        assert_eq!(delete_op().version(), 9);
    }

    #[test]
    fn adr0033_text_family後置條件攔下誤刪被引用者() {
        let content = odt_content(
            &format!(
                "{}{}{}",
                para_style("P1"),
                text_style("T1"),
                text_style("T2")
            ),
            r#"<text:p text:style-name="P1"><text:span text:style-name="T1">x</text:span><text:span text:style-name="T2">y</text:span></text:p>"#,
        );
        // 偽造：刪掉仍被 text:span 引用的 T2。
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
        let error = verify_repair_postconditions(&delete_text_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .unwrap_err();
        assert!(
            matches!(
                error.diagnostic().code.as_str(),
                "REPAIR_POSTCONDITION_DANGLING_REFERENCE"
                    | "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"
                    | "REPAIR_POSTCONDITION_DELETION_SET_MISMATCH"
            ),
            "實際碼：{}",
            error.diagnostic().code
        );
    }

    #[test]
    fn adr0033_text_family後置條件攔下對保留樣式的竄改() {
        let content = odt_content(
            &format!("{}{}", text_style("T1"), text_style("TORPHAN")),
            r#"<text:p text:style-name="P1"><text:span text:style-name="T1">x</text:span></text:p>"#,
        );
        // 偽造：刪掉孤兒**且**竄改保留者的屬性 —— P-3 必須攔下。
        let sabotaged = odt_content(
            &r#"<style:style style:name="T1" style:family="text"><style:text-properties fo:font-weight="normal"/></style:style>"#.to_owned(),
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
        let error = verify_repair_postconditions(&delete_text_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .unwrap_err();
        assert!(
            matches!(
                error.diagnostic().code.as_str(),
                "REPAIR_POSTCONDITION_STYLE_MODIFIED"
                    | "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"
            ),
            "實際碼：{}",
            error.diagnostic().code
        );
    }

    #[test]
    fn adr0030_保守掃描以token比對涵蓋清單型引用屬性() {
        // `text:class-names="A P2"` 的整值不等於 `P2`；token 化後必須算成引用。
        let content = odt_content(
            &format!("{}{}", para_style("P1"), para_style("P2")),
            r#"<text:p text:style-name="P1" text:class-names="A P2">x</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(&delete_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control()).unwrap(),
            0,
            "P2 被 class-names 引用，不得判為未引用"
        );
    }

    #[test]
    fn adr0030_未引用者被刪而被引用者保留() {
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
            measure_repair_metric(&delete_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control()).unwrap(),
            2
        );
        let execution =
            execute_repair_operation(&content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &delete_op(), &control())
                .unwrap();
        assert_eq!(execution.metric.before, 2);
        assert_eq!(execution.metric.after, 0);
        let out = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(out.contains(r#"style:name="P1""#));
        assert!(!out.contains("ORPHAN1") && !out.contains("ORPHAN2"));
        // 三道後置條件皆通過
        verify_repair_postconditions(&delete_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .unwrap();
    }

    #[test]
    fn adr0030_後置條件攔下誤刪被引用的樣式() {
        // 手工偽造一個「刪掉仍被引用者」的執行結果，後置條件必須攔下。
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
        let error = verify_repair_postconditions(&delete_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .unwrap_err();
        assert!(
            matches!(
                error.diagnostic().code.as_str(),
                "REPAIR_POSTCONDITION_DANGLING_REFERENCE"
                    | "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"
                    | "REPAIR_POSTCONDITION_DELETION_SET_MISMATCH"
            ),
            "實際碼：{}",
            error.diagnostic().code
        );
    }

    #[test]
    fn adr0030_後置條件攔下對保留樣式的竄改() {
        let content = odt_content(
            &format!("{}{}", para_style("P1"), para_style("ORPHAN")),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        // 刪了孤兒，但順手改了 P1 的屬性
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
        let error = verify_repair_postconditions(&delete_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &execution, &control())
        .unwrap_err();
        assert!(
            matches!(
                error.diagnostic().code.as_str(),
                "REPAIR_POSTCONDITION_STYLE_MODIFIED"
                    | "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"
            ),
            "實際碼：{}",
            error.diagnostic().code
        );
    }

    #[test]
    fn adr0030_fail_closed條件各自成立() {
        let styles = minimal_styles();
        // style:map（條件樣式）
        let with_map = odt_content(
            &format!(
                r#"{}<style:style style:name="C1" style:family="paragraph"><style:map style:condition="x" style:apply-style-name="P1"/></style:style>"#,
                para_style("P1")
            ),
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        assert_eq!(
            execute_repair_operation(&with_map, &styles, &crate::package_update::ExtraParts::default(), &delete_op(), &control())
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_CONDITIONAL_STYLE_UNSUPPORTED"
        );

        // automatic → automatic 的 parent 鏈
        let chained = odt_content(
            &format!(
                r#"{}<style:style style:name="P2" style:family="paragraph" style:parent-style-name="P1"/>"#,
                para_style("P1")
            ),
            r#"<text:p text:style-name="P2">x</text:p>"#,
        );
        assert_eq!(
            execute_repair_operation(&chained, &styles, &crate::package_update::ExtraParts::default(), &delete_op(), &control())
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_AUTOMATIC_STYLE_CHAIN_UNSUPPORTED"
        );

        // 非 text family
        let spreadsheet = format!(
            r#"<?xml version="1.0"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}"><office:body><office:spreadsheet/></office:body></office:document-content>"#
        );
        assert_eq!(
            execute_repair_operation(spreadsheet.as_bytes(), &styles, &crate::package_update::ExtraParts::default(), &delete_op(), &control())
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED"
        );

        // 缺 style:name
        let nameless = odt_content(
            r#"<style:style style:family="paragraph"/>"#,
            r#"<text:p>x</text:p>"#,
        );
        assert_eq!(
            execute_repair_operation(&nameless, &styles, &crate::package_update::ExtraParts::default(), &delete_op(), &control())
                .unwrap_err()
                .diagnostic()
                .code,
            "REPAIR_STYLE_NAME_MISSING"
        );
    }

    #[test]
    fn adr0030_指向common_style的parent不觸發fail_closed() {
        // P7-ODT-AUTOMATIC.odt 實測：6 個 automatic style 有 5 個帶 parent，
        // 全部指向 common style。按「有 parent 即拒」實作會拒絕幾乎所有真實文件。
        let content = odt_content(
            r#"<style:style style:name="P1" style:family="paragraph" style:parent-style-name="Standard"/>"#,
            r#"<text:p text:style-name="P1">x</text:p>"#,
        );
        assert_eq!(
            measure_repair_metric(&delete_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control()).unwrap(),
            0
        );
    }

    /// ADR-0055 §3.1：`remap_projection_failure()` 對**控制／資源類**核心碼原樣回傳。
    ///
    /// 重映後的碼以 `REPAIR_` 起首，會被協定面的收攏臂變成
    /// `REPAIR_PRECONDITION_UNSUPPORTED`（`operation`／exit 5）——對取消、逾時
    /// 與資源邊界皆為假。本測試釘的是「哪些碼**不**進包裝」。
    #[test]
    fn adr0055_控制與資源類投影失敗原樣回傳不套包裝() {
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
            .expect_err("必須維持 Err");
            assert_eq!(
                error.diagnostic().code.as_str(),
                code,
                "{code} 的真碼是 RESOURCE_*，不得被重寫成 REPAIR_*"
            );
        }
    }

    /// 同一函式的**另一半**：XML **格式**群與投影碼仍須維持重映。
    ///
    /// ADR-0055 §3.2 的分界是**真值**——格式群的現行公開碼與訊息為真，
    /// 沒有為假之處就沒有改它的授權。這一格使「只放行該放行的」可檢查。
    #[test]
    fn adr0055_xml格式群與投影碼仍維持重映() {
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
            .expect_err("必須維持 Err");
            assert_eq!(
                error.diagnostic().code.as_str(),
                "REPAIR_POSTCONDITION_PROJECTION_FAILED"
            );
            assert_eq!(
                error.diagnostic().detail.as_deref(),
                Some(code),
                "原碼須經 detail 帶到 β 巢狀訊息表"
            );
        }
    }

    /// ADR-0055 §5.2 `T2`：後置條件的**專屬預算**（ADR-0030 §2.5.2）逾時後，
    /// 錯誤以 `DEADLINE_EXCEEDED` **原樣**上浮，而非 `REPAIR_POSTCONDITION_*`。
    ///
    /// 這一格走的是真實路徑（`verify_repair_postconditions` → `projections_of`
    /// → `preflight_xml` 的逐輪 `control.check()`），不是直餵。
    #[test]
    fn adr0055_後置條件逾時以deadline原樣上浮() {
        let (content, styles) = fixture_parts("P7-ODT-AUTOMATIC.odt");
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
        let error = verify_repair_postconditions(&RepairOperation::ConvergeDuplicateAutomaticStyles {
                style_family: StyleFamily::Paragraph, }, &content, &styles, &crate::package_update::ExtraParts::default(), &execution, &expired)
        .expect_err("零預算必然逾時");
        assert_eq!(error.diagnostic().code.as_str(), "DEADLINE_EXCEEDED");
    }

    // ---- ADR-0064：規範化序列化單射且涵蓋全部子節點 ----

    /// 可調整內部與額外屬性的 paragraph automatic style。
    fn adr0064_style(name: &str, extra_attributes: &str, inner: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="paragraph"{extra_attributes}>{inner}</style:style>"#
        )
    }

    const ADR0064_PROPS: &str = r#"<style:paragraph-properties fo:margin-top="0cm"/>"#;

    fn adr0064_group_count(styles: &str) -> usize {
        let content = odt_content(
            styles,
            r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p>"#,
        );
        let (xot, document) = parse(&content, &control()).expect("fixture 必須可剖析");
        duplicate_groups(&xot, document, StyleFamily::Paragraph).len()
    }

    /// 每一格自帶**正控制**：拿掉差異之後必須成群。沒有它，「不成群」與
    /// 「分群整個壞掉」在斷言上不可區分（反平凡護欄）。
    fn adr0064_差異使兩者不成群(
        label: &str,
        a_extra: &str,
        a_inner: &str,
        b_extra: &str,
        b_inner: &str,
    ) {
        let differing = format!(
            "{}{}",
            adr0064_style("A", a_extra, a_inner),
            adr0064_style("B", b_extra, b_inner)
        );
        assert_eq!(
            adr0064_group_count(&differing),
            0,
            "{label}：有差異者不得成群"
        );
        let identical = format!(
            "{}{}",
            adr0064_style("A", a_extra, a_inner),
            adr0064_style("B", a_extra, a_inner)
        );
        assert_eq!(
            adr0064_group_count(&identical),
            1,
            "{label} 的正控制：拿掉差異之後必須成群"
        );
    }

    /// `T1`：僅差在內嵌註解。
    #[test]
    fn adr0064_t1註解使兩者不成群() {
        adr0064_差異使兩者不成群(
            "T1 註解",
            "",
            &format!("<!--x-->{ADR0064_PROPS}"),
            "",
            ADR0064_PROPS,
        );
    }

    /// `T2`：僅差在內嵌非空白文字。以 `#xA` 之後的形態設計（ADR-0064 §3.3
    /// 殘差清單：行尾正規化屬觀察面）。
    #[test]
    fn adr0064_t2文字使兩者不成群() {
        adr0064_差異使兩者不成群(
            "T2 非空白文字",
            "",
            &format!("x{ADR0064_PROPS}"),
            "",
            ADR0064_PROPS,
        );
    }

    /// `T2b`：僅差在內嵌空白文字（pretty-print 情形）。
    #[test]
    fn adr0064_t2b空白文字使兩者不成群() {
        adr0064_差異使兩者不成群(
            "T2b 空白文字",
            "",
            &format!("\n  {ADR0064_PROPS}"),
            "",
            ADR0064_PROPS,
        );
    }

    /// `T3`：僅差在 PI。
    #[test]
    fn adr0064_t3處理指令使兩者不成群() {
        adr0064_差異使兩者不成群(
            "T3 PI",
            "",
            &format!("<?keep d?>{ADR0064_PROPS}"),
            "",
            ADR0064_PROPS,
        );
    }

    /// `T3b`：僅差在**子節點順序**。舊編碼跳過非元素子節點，故兩者同碼。
    #[test]
    fn adr0064_t3b子節點順序使兩者不成群() {
        adr0064_差異使兩者不成群(
            "T3b 子節點順序",
            "",
            &format!("<!--a-->{ADR0064_PROPS}"),
            "",
            &format!("{ADR0064_PROPS}<!--a-->"),
        );
    }

    /// `T4`：僅差在**局部 `xmlns` 宣告**。舊編碼只讀 `attributes()`，
    /// 而 xot 把宣告放在相斥的 `namespaces()` 面上（ADR-0064 §2.4.1 前提 1）。
    #[test]
    fn adr0064_t4局部命名空間宣告使兩者不成群() {
        adr0064_差異使兩者不成群(
            "T4 局部 xmlns",
            r#" xmlns:zz="urn:zz""#,
            ADR0064_PROPS,
            "",
            ADR0064_PROPS,
        );
    }

    /// `T6b`：型別標籤。**內容相同**的文字節點與註解節點不得同碼——
    /// 長度前綴讓兩者的酬載都是 `<len>:<內容>`，**只有型別標籤能分辨它們**
    /// （這正是拿掉型別標籤時唯一會壞的那一對，見 ADR-0064 §5.2 `S6d`）。
    #[test]
    fn adr0064_t6b型別標籤區分文字與註解() {
        adr0064_差異使兩者不成群(
            "T6b 型別標籤",
            "",
            &format!("keep{ADR0064_PROPS}"),
            "",
            &format!("<!--keep-->{ADR0064_PROPS}"),
        );
    }

    /// `T5`（**接受性**）：完全相同的兩個定義必須成群。
    ///
    /// 這一鍵**單獨不足以**構成接受證據——`N1`（指紋恆為常數）下它仍綠。
    /// 它的作用是：本 ADR 的收緊**不得**把真正的重複也拆散。
    #[test]
    fn adr0064_t5完全相同者仍成群() {
        let styles = format!(
            "{}{}",
            adr0064_style("A", "", ADR0064_PROPS),
            adr0064_style("B", "", ADR0064_PROPS)
        );
        assert_eq!(adr0064_group_count(&styles), 1);
    }

    /// `T6`：**ADR-0064 §1.1 的固定 fixture**。兩個 `style:style` 的展開屬性
    /// 不同（`{urn:n}a="foo:b=bar"` vs `{urn:n:a=foo}b="bar"`），舊編碼
    /// **完全相同**（已以 xot 實跑複驗）。合法 XML，不需任何非法字元。
    #[test]
    fn adr0064_t6合法碰撞不再使兩者成群() {
        let doc = |second: &str| {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}" xmlns:x="urn:n" xmlns:y="urn:n:a=foo"><office:automatic-styles><style:style style:name="A" style:family="paragraph" x:a="foo:b=bar"/>{second}</office:automatic-styles><office:body><office:text><text:p text:style-name="A">a</text:p><text:p text:style-name="B">b</text:p></office:text></office:body></office:document-content>"#
            )
            .into_bytes()
        };
        let count = |bytes: &[u8]| {
            let (xot, document) = parse(bytes, &control()).expect("fixture 必須可剖析");
            duplicate_groups(&xot, document, StyleFamily::Paragraph).len()
        };
        assert_eq!(
            count(&doc(
                r#"<style:style style:name="B" style:family="paragraph" y:b="bar"/>"#
            )),
            0,
            "碰撞對不得成群——它們的展開屬性不同"
        );
        // 正控制：真的相同時必須成群。
        assert_eq!(
            count(&doc(
                r#"<style:style style:name="B" style:family="paragraph" x:a="foo:b=bar"/>"#
            )),
            1,
            "正控制：展開屬性相同者必須成群"
        );
    }

    /// `T7`：ADR-0064 §2.4.1 前提 2 的常駐化——**xot 升版回歸哨兵**。
    /// 這不是「本 ADR 正確」的證據（四例撐不起全稱），而是釘住
    /// 「xot 不會在升版後開始改寫局部 xmlns 宣告」這個外部相依。
    #[test]
    fn adr0064_t7_xot保留局部命名空間宣告() {
        let cases = [
            r#"<r xmlns:a="urn:a"><c xmlns:b="urn:b" b:x="1"/></r>"#,
            r#"<r xmlns:a="urn:a"><c xmlns:b="urn:b"/></r>"#, // 宣告但未使用
            r#"<r xmlns:a="urn:a"><c xmlns:a="urn:a2" a:x="1"/></r>"#, // 同 prefix 遮蔽
            r#"<r xmlns="urn:d"><c xmlns="urn:e"/></r>"#,     // 預設命名空間切換
        ];
        for case in cases {
            let mut xot = Xot::new();
            let document = xot.parse(case).expect("case 必須可剖析");
            let rendered = xot.to_string(document).expect("必須可序列化");
            assert_eq!(rendered, case, "round-trip 必須逐 byte 相同：{case}");
            let mut again = Xot::new();
            let reparsed = again.parse(&rendered).expect("必須可重新剖析");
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
                "命名空間宣告必須逐節點相同：{case}"
            );
        }
    }

    /// ADR-0064 §3.2 的單射宣稱以**樹的子節點**為域——`children()` 永不產生
    /// attribute／namespace 節點。這一條被 `encode_node()` 的 `'A'`／`'N'`
    /// 分支直接依賴。
    #[test]
    fn adr0064_子節點永不為屬性或命名空間節點() {
        let content = odt_content(
            &format!("{}{}", para_style("P1"), text_style("T1")),
            r#"<text:p text:style-name="P1"><text:span text:style-name="T1">a</text:span></text:p>"#,
        );
        let (xot, document) = parse(&content, &control()).expect("fixture 必須可剖析");
        for node in xot.descendants(document) {
            for child in xot.children(node) {
                assert!(
                    !matches!(xot.value(child), Value::Attribute(_) | Value::Namespace(_)),
                    "ADR-0064 §3.2 的單射宣稱以樹的子節點為域"
                );
            }
        }
    }

    // ---- ADR-0065：實際變更的選取健全性覆核 ----

    /// 注入用的 selector：只挑指定名稱的 automatic style。
    ///
    /// ADR-0065 §5.2.1：注入**共用**的選取結果——`P-3` 的 expected 與 `P-4` 的重建
    /// 都用它，故那兩道**依構造放行**，只有 `P-5` 會攔。只污染 executor 測不到新 gate。
    fn adr0065_select_named(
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

    /// `TARGET`（paragraph）只被 `body_reference` 引用；`P1` 被一個 `text:p` 引用。
    fn adr0065_delete_doc(extra_styles: &str, body_reference: &str, with_target: bool) -> Vec<u8> {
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

    fn adr0065_delete_error(extra_styles: &str, body_reference: &str) -> PackageError {
        let input = adr0065_delete_doc(extra_styles, body_reference, true);
        let output = adr0065_delete_doc(extra_styles, body_reference, false);
        verify_delete_postconditions_with_selection(
            &input,
            &minimal_styles(),
            &output,
            StyleFamily::Paragraph,
            &control(),
            adr0065_select_named(&["TARGET"]),
        )
        .expect_err("P-5 必須攔下：被刪的樣式在輸出中仍被 schema 分類的位址引用")
    }

    /// `T1`：`text:a@text:style-name`（`KnownUnread`）。
    ///
    /// 這正是 ADR-0062 §3.3 登錄的可達反例：該引用不計入
    /// `unresolved_style_refs`、不產生 `ProjectionNode`，故 `P-1`／`P-2` 是盲的；
    /// `P-3`／`P-4` 與注入的選取同源。**只有 `P-5` 攔得住。**
    #[test]
    fn adr0065_t1被text_a引用者被誤刪時p5攔下() {
        let error = adr0065_delete_error(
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
            .expect("detail 必須帶具體邊界");
        assert!(detail.starts_with("TARGET@"), "detail={detail}");
        assert!(detail.contains(":a@"), "detail 要指出載體元素：{detail}");
    }

    /// `T2`：`text:class-names`（`KnownUnread`，**list 型**——行使空白切分）。
    #[test]
    fn adr0065_t2被class_names引用者被誤刪時p5攔下() {
        let error = adr0065_delete_error(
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
            "detail 要指出是 class-names"
        );
    }

    /// `C2`（**分工對照，不是本 ADR 的功勞**）：`style:parent-style-name`（`Chain`）。
    ///
    /// 原本登錄為 `T3`（「只有 `P-5` 攔得住」），**變異測試證明那是空真**：
    /// 刪掉親鏈目標會使投影的 `unresolved_style_refs` 增加，**`P-1` 先攔**，
    /// 且 `P-1` 用的是**同一個碼**（`REPAIR_POSTCONDITION_DANGLING_REFERENCE`）。
    /// `S6a`（`P-5` 只掃 `NodeRef`）下原測試**仍綠**——它從來沒行使到 `P-5`。
    ///
    /// 兩者以 `detail` 區分：`P-1` **不帶** detail，`P-5` 帶
    /// `<名>@<元素>@<屬性>`。本測試據此釘住「是 `P-1` 先攔」這個事實。
    ///
    /// **`P-5` 對 `Chain` 類載體的涵蓋因此沒有隔離性的行為測試**
    /// ——只由 `adr0065_引用載體集合恰為content側三類` 從結構上釘住。
    /// 已登錄於 ADR-0065 §6。
    #[test]
    fn adr0065_c2親鏈引用由p1先攔() {
        let error = adr0065_delete_error(
            r#"<style:style style:name="CHILD" style:family="paragraph" style:parent-style-name="TARGET"><style:paragraph-properties fo:margin-top="2cm"/></style:style>"#,
            r#"<text:p text:style-name="CHILD">x</text:p>"#,
        );
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_DANGLING_REFERENCE"
        );
        assert!(
            error.diagnostic().detail.is_none(),
            "無 detail ⇒ 是 `P-1` 發的；若哪天變成 `P-5` 先攔，本測試會紅並提醒重新登錄"
        );
    }

    /// `T6`（**接受性**）：`NotAReference` 三元組上的同名值**不得**使 `P-5` 觸發。
    ///
    /// **非注入版本是空真**——`referenced_tokens()` 會把 `table:table@table:name`
    /// 的同名值算成引用，該樣式根本不會進 `doomed`（獨立覆核 M8 查出草稿此處
    /// 為平凡通過）。故本鍵也以注入行使。
    #[test]
    fn adr0065_t6_not_a_reference位址不使p5觸發() {
        let table = r#"<table:table xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" table:name="TARGET"/>"#;
        let input = adr0065_delete_doc("", table, true);
        let output = adr0065_delete_doc("", table, false);
        verify_delete_postconditions_with_selection(
            &input,
            &minimal_styles(),
            &output,
            StyleFamily::Paragraph,
            &control(),
            adr0065_select_named(&["TARGET"]),
        )
        .expect("table:name 屬 NotAReference，P-5 不得觸發");
    }

    /// `T8`（**接受性**）：跨 family 同名。
    ///
    /// 釘住 §2.4.1 第 1 步——`referenced_tokens()` **family-blind**，
    /// 故 text 的 `SHARED` 被引用時，paragraph 的 `SHARED` **根本不會被刪**。
    /// 這是 ADR-0060／ADR-0063 修過的形狀。
    #[test]
    fn adr0065_t8跨family同名不使p5觸發() {
        let content = odt_content(
            &format!(
                r#"{}<style:style style:name="SHARED" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>{}"#,
                para_style("P1"),
                text_style("SHARED")
            ),
            r#"<text:p text:style-name="P1"><text:span text:style-name="SHARED">a</text:span></text:p>"#,
        );
        let (xot, document) = parse(&content, &control()).expect("fixture 必須可剖析");
        let doomed = unreferenced_automatic_styles(&xot, document, StyleFamily::Paragraph);
        assert!(
            doomed.is_empty(),
            "family-blind 掃描必須使 paragraph 的 SHARED 也被保留"
        );
        // 度量因此為 0——沒有東西可刪，`P-5` 也就無從觸發。
        assert_eq!(
            measure_repair_metric(&delete_op(), &content, &minimal_styles(), &crate::package_update::ExtraParts::default(), &control()).unwrap(),
            0
        );
    }

    /// `T9`：§2.4.2 **聯合覆蓋定理的前提釘樁**。
    ///
    /// 被刪名稱若出現在**未分類**的三元組上，投影層即拒絕，`P-5` **不可達**。
    /// 若日後把 `projections_of()` 移到 `P-5` 之後，本測試會紅。
    ///
    /// **載體是外來命名空間的合成屬性。** 本測試原用 `draw:rect@draw:style-name`，
    /// 而 ADR-0083 §2.1 把它收進分類表，於是投影通過、`P-5` 反而觸發
    /// （`REPAIR_POSTCONDITION_DANGLING_REFERENCE`）——本測試的前提死掉了。
    /// 分類表按定義會長到任何「值可能是樣式名」的真實三元組上，故沒有真實三元組
    /// 能長期擔任「恆未分類」；同一處置見
    /// `tools/build_projection_fixtures.py` 的 `unclassified_reference()`。
    #[test]
    fn adr0065_t9未分類載體在投影層即被拒() {
        // 外來命名空間的屬性不在任何 ODF 規範內，故不會被後續 ADR 收進分類表。
        let unclassified = r#"<draw:rect xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:probe="urn:x-odf-rs:test:unclassified:1.0" probe:style-ref="TARGET"/>"#;
        let input = adr0065_delete_doc("", unclassified, true);
        let output = adr0065_delete_doc("", unclassified, false);
        // **見證未分類**（`ADR-0083` §4 判準 5 第 2 件）：本測試的全部說服力繫於
        // 「該三元組確實不在分類表內」。沒有這行斷言時，日後任何一次補列都會讓本測試
        // 自「證明閘門會擋」靜默退化成「證明閘門讓它過」——而兩者在測試名稱上不可分。
        // ADR-0083 的補列即實際發生過一次（原見證 `draw:rect@draw:style-name` 被分類，
        // 本測試讀出 `REPAIR_POSTCONDITION_DANGLING_REFERENCE`）。
        assert!(
            crate::projection::classify_reference(
                "content.xml",
                (
                    "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0",
                    "rect"
                ),
                ("urn:x-odf-rs:test:unclassified:1.0", "style-ref"),
            )
            .is_none(),
            "本測試假設該三元組未分類；若日後將其分類，須改用另一個未分類者"
        );
        let error = verify_delete_postconditions_with_selection(
            &input,
            &minimal_styles(),
            &output,
            StyleFamily::Paragraph,
            &control(),
            adr0065_select_named(&["TARGET"]),
        )
        .expect_err("未分類載體必須在投影層即被拒");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_PROJECTION_FAILED",
            "必須止於投影層，而不是走到 P-5"
        );
    }

    /// ADR-0065 §3.1／§2.4.2：`P-5` 用的載體集合**恰為** content 側三類，
    /// 且三列 `NotAReference` 明確不在其中（獨立覆核 S3）。
    ///
    /// 分類表日後變動時，本測試使實作與聯合覆蓋定理**不得靜默分叉**。
    #[test]
    fn adr0065_引用載體集合恰為content側三類() {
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
                RefClass::NodeRef | RefClass::Chain | RefClass::KnownUnread if content_side => {
                    assert!(carriers.contains(&key), "content 側三類必須全在：{key:?}");
                    expected += 1;
                }
                RefClass::NotAReference => {
                    assert!(!carriers.contains(&key), "NotAReference 不得在內：{key:?}");
                }
                _ => {}
            }
        }
        assert_eq!(carriers.len(), expected, "不得多出表外的三元組");
        assert!(expected > 0, "反平凡：集合不得為空");
    }

    /// 注入用的 converge selector：回一個手造的群。
    fn adr0065_select_group(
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

    /// `A` 與 `B` 各被一個 `text:p` 使用；`converged` 為真時 `B` 的使用者改指 `A`。
    fn adr0065_converge_doc(a_definition: &str, b_definition: &str, converged: bool) -> Vec<u8> {
        let second = if converged { "A" } else { "B" };
        odt_content(
            &format!("{a_definition}{b_definition}"),
            &format!(
                r#"<text:p text:style-name="A">a</text:p><text:p text:style-name="{second}">b</text:p>"#
            ),
        )
    }

    fn adr0065_converge_result(a_definition: &str, b_definition: &str) -> Result<()> {
        verify_converge_postconditions_with_selection(
            &adr0065_converge_doc(a_definition, b_definition, false),
            &minimal_styles(),
            &adr0065_converge_doc(a_definition, b_definition, true),
            StyleFamily::Paragraph,
            &control(),
            adr0065_select_group("A", &["B"]),
        )
    }

    /// 造一個 paragraph automatic style；`inner` 是 `style:style` 的內容。
    fn adr0065_style(name: &str, inner: &str) -> String {
        format!(
            r#"<style:style style:name="{name}" style:family="paragraph">{inner}</style:style>"#
        )
    }

    /// `T4`：canonical 換成一個**只差在投影未對映屬性**的樣式。
    ///
    /// `Q-1`–`Q-6` 全部放行——ADR-0065 §1.3 第 2 點：`converge` 的語意層**不比**
    /// `skippedUnmappedProperties`（真實 corpus 上該值合計 3,204、非零 9/10）。
    #[test]
    fn adr0065_t4未對映屬性的差異由q7攔下() {
        let props = |value: &str| {
            format!(
                r#"<style:paragraph-properties xmlns:zz="urn:zz" fo:margin-top="1cm" zz:custom="{value}"/>"#
            )
        };
        let error = adr0065_converge_result(
            &adr0065_style("A", &props("one")),
            &adr0065_style("B", &props("two")),
        )
        .expect_err("Q-7 必須攔下：新舊定義不等價");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_NOT_EQUIVALENT"
        );
        assert_eq!(error.diagnostic().detail.as_deref(), Some("B->A"));
    }

    /// `T5`：只差在**內嵌註解**。
    #[test]
    fn adr0065_t5註解的差異由q7攔下() {
        let error = adr0065_converge_result(
            &adr0065_style(
                "A",
                r#"<!--x--><style:paragraph-properties fo:margin-top="1cm"/>"#,
            ),
            &adr0065_style("B", r#"<style:paragraph-properties fo:margin-top="1cm"/>"#),
        )
        .expect_err("Q-7 必須攔下");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_NOT_EQUIVALENT"
        );
    }

    /// `T5c`：只差在**局部 `xmlns` 宣告**（投影不讀命名空間宣告）。
    #[test]
    fn adr0065_t5c命名空間宣告的差異由q7攔下() {
        let error = adr0065_converge_result(
            &format!(
                r#"<style:style xmlns:zz="urn:zz" style:name="A" style:family="paragraph"><style:paragraph-properties fo:margin-top="1cm"/></style:style>"#
            ),
            &adr0065_style("B", r#"<style:paragraph-properties fo:margin-top="1cm"/>"#),
        )
        .expect_err("Q-7 必須攔下");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_NOT_EQUIVALENT"
        );
    }

    /// `T10`：同 family 同名**兩個內容不同**的定義參與改寫
    /// ⇒ `Q-7` 的 **exactly-one 臂**（ADR-0065 §3.2.1）。
    ///
    /// 兩個定義的差異取**投影看不見**者——差在已對映屬性時 `Q-2` 會先攔
    /// （見 `adr0065_c1已對映屬性的差異由q2先攔`），就測不到本臂。
    #[test]
    fn adr0065_t10同名重複定義由exactly_one臂攔下() {
        // 兩個 `B` 的差異必須是**投影看不見的**（此處為內嵌註解），
        // 否則 `Q-2` 會先攔，測不到 exactly-one 臂。
        let duplicated = format!(
            "{}{}",
            adr0065_style("B", r#"<style:paragraph-properties fo:margin-top="1cm"/>"#),
            adr0065_style(
                "B",
                r#"<!--x--><style:paragraph-properties fo:margin-top="1cm"/>"#
            )
        );
        let error = adr0065_converge_result(
            &adr0065_style("A", r#"<style:paragraph-properties fo:margin-top="1cm"/>"#),
            &duplicated,
        )
        .expect_err("Q-7 的 exactly-one 臂必須攔下");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_CONVERGENCE_TARGET_NOT_EQUIVALENT"
        );
        assert_eq!(
            error.diagnostic().detail.as_deref(),
            Some("B#ambiguous-definition")
        );
    }

    /// `C1`（**分工對照，不是本 ADR 的功勞**）：差異在**投影已對映**的屬性
    /// ⇒ **`Q-2` 先攔**，`Q-7` 走不到。
    ///
    /// 記錄以免把 `Q-7` 讀成「取代 `Q-2`」：它補的是投影看不見的那一塊。
    #[test]
    fn adr0065_c1已對映屬性的差異由q2先攔() {
        let error = adr0065_converge_result(
            &adr0065_style("A", r#"<style:paragraph-properties fo:margin-top="1cm"/>"#),
            &adr0065_style("B", r#"<style:paragraph-properties fo:margin-top="9cm"/>"#),
        )
        .expect_err("Q-2 必須先攔");
        assert_eq!(
            error.diagnostic().code,
            "REPAIR_POSTCONDITION_COMPUTED_STYLE_CHANGED"
        );
    }

    /// **接受性**：真正的重複群仍然通過全部七道（含 `Q-7`）。
    #[test]
    fn adr0065_真正的重複群仍然通過q7() {
        let definition = r#"<style:paragraph-properties fo:margin-top="1cm"/>"#;
        adr0065_converge_result(
            &adr0065_style("A", definition),
            &adr0065_style("B", definition),
        )
        .expect("完全相同的定義必須通過");
    }

    // ================= ADR-0074：`delete_unused_converted_named_styles` =================

    /// `office:styles` 內含三個指紋樣式的 `styles.xml`。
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
    fn adr0074_零引用的指紋具名樣式被刪而使用者自己的樣式不動() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="MyOwnStyle">x</text:p>"#);
        let execution =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &converted_op(), &control()).unwrap();

        // 度量是**候選數**（＝側邊欄條目）：三個指紋樣式全數零引用 ⇒ 全刪，3 → 0。
        assert_eq!(execution.metric.before, 3);
        assert_eq!(execution.metric.after, 0);

        let rewritten = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(!rewritten.contains("WW8Num1"), "指紋樣式應被刪");
        assert!(!rewritten.contains("WW_TextBody"), "指紋樣式應被刪");
        assert!(!rewritten.contains("WW8Num2"), "text:list-style 也在元素域內");
        assert!(
            rewritten.contains("MyOwnStyle"),
            "使用者自己的樣式不在圍欄內，一個字都不得動"
        );
    }

    #[test]
    fn adr0074_只宣告並只重寫styles_xml() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let execution =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &converted_op(), &control()).unwrap();
        assert_eq!(converted_op().declared_parts(), vec!["styles.xml".to_owned()]);
        assert_eq!(execution.rewritten.len(), 1);
        assert_eq!(execution.rewritten[0].0, "styles.xml");
    }

    #[test]
    fn adr0074_被引用者不刪() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);
        let execution =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &converted_op(), &control()).unwrap();
        assert_eq!(execution.metric.before, 3, "候選數不受引用與否影響");
        assert_eq!(execution.metric.after, 1, "被引用的那一個必須存活");
        let rewritten = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(rewritten.contains("WW8Num1"), "在用的樣式不得被刪");
    }

    /// **釘住 ADR-0074 §2.3 的規則選擇。**
    ///
    /// `draw:name` 的 local name 不以 `style-name` 結尾、也不是 `class-names`，
    /// 故**較窄的 local-name 規則看不見它**，會把 `WW8Num1` 判為零引用而刪掉。
    /// 保守 token 掃描看得見 ⇒ 不刪。此測試在改回 local-name 規則時變紅。
    #[test]
    fn adr0074_保守規則看得見非style_name屬性的引用() {
        let styles = converted_styles("");
        let content = body(r#"<text:p><draw:frame xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" draw:name="WW8Num1"/></text:p>"#);
        let execution =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &converted_op(), &control()).unwrap();
        assert_eq!(
            execution.metric.after, 1,
            "任意屬性的 token 相等即算引用——local-name 規則在此會漏算而誤刪"
        );
        let rewritten = String::from_utf8(execution.rewritten[0].1.clone()).unwrap();
        assert!(rewritten.contains("WW8Num1"));
    }

    /// **釘住 ADR-0074 §2.3 的掃描域。**
    ///
    /// 引用只出現在 `content.xml`／`styles.xml` **之外**的 part。域若縮回兩個
    /// part，此測試變紅——那正是研究紀錄 §6.1 登錄的缺口。
    #[test]
    fn adr0074_引用可以只出現在其他part內() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let settings = br#"<?xml version="1.0" encoding="UTF-8"?><root><item name="WW8Num1"/></root>"#.to_vec();

        let without =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &converted_op(), &control()).unwrap();
        assert_eq!(without.metric.after, 0, "不看其他 part 時，三個都算零引用而全刪");

        let with = execute_repair_operation(
            &content,
            &styles,
            &extra_with(vec![settings]),
            &converted_op(),
            &control(),
        )
        .unwrap();
        assert_eq!(with.metric.after, 1, "其他 part 內的引用必須算數 ⇒ 該樣式存活");
        let rewritten = String::from_utf8(with.rewritten[0].1.clone()).unwrap();
        assert!(rewritten.contains("WW8Num1"));
    }

    /// 候選自身的 `style:name` 宣告不是對自己的引用——否則零個可刪。
    ///
    /// 這條看似顯然，但它正是本操作量測第一版**靜默失效**之處：排除集合的
    /// 型別與比較對象不同（`bytes` vs `str`），`in` 恆為 false，於是每個樣式
    /// 都被自己的宣告「引用」，可刪數變成 0。
    #[test]
    fn adr0074_自身宣告不算引用() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let execution =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &converted_op(), &control()).unwrap();
        assert_eq!(execution.metric.after, 0, "自身宣告若被算成引用，一個都刪不掉");
    }

    /// **`A2` 的紅路徑**（2026-08-26 覆核者的構造）。
    ///
    /// 舊 checker 以**空的** extra corpus 重算、只要求 `removed ⊆ expected_doomed`。
    /// 只在其他 part 被引用的名字仍落在該上界內 ⇒ **誤刪照樣通過**。
    /// 現在後置條件收到與 selector 相同的語料並要求**相等**，故必須擋下。
    #[test]
    fn adr0074_a2_只在其他part被引用者遭刪必須被擋() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let settings = br#"<?xml version="1.0"?><root><item name="WW8Num1"/></root>"#.to_vec();
        let corpus = extra_with(vec![settings]);

        // 正常路徑：`WW8Num1` 因 settings 內的引用而存活。
        let honest =
            execute_repair_operation(&content, &styles, &corpus, &converted_op(), &control())
                .unwrap();
        assert_eq!(honest.metric.after, 1, "其他 part 的引用必須保住它");

        // 偽造：執行路徑「像沒有 extra corpus 一樣」，把它也刪掉。
        let rogue =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &converted_op(), &control()).unwrap();
        assert_eq!(rogue.metric.after, 0, "偽造路徑確實多刪了一個");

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
            "後置條件收到完整語料後，必須擋下這次誤刪：{verdict:?}"
        );
    }

    /// 反向：少刪也必須被擋（`removed == expected_doomed` 的另一半）。
    ///
    /// 只寫「多刪要擋」的話，`removed ⊂ expected_doomed` 會靜默通過——
    /// 那正是舊 checker 的形狀。
    #[test]
    fn adr0074_a2_少刪也必須被擋() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let full =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &converted_op(), &control()).unwrap();
        // 偽造一個「只刪了一部分」的輸出：把原始 styles.xml 當成結果。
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
        assert!(verdict.is_err(), "一個都沒刪卻宣稱刪了，必須被擋：{verdict:?}");
    }

    /// **`A3` 的紅路徑**（2026-08-26 覆核者的構造）。
    ///
    /// 候選數確實由 3 降為 0，但輸出中的**非候選**樣式 `MyOwnStyle` 被改名。
    /// 舊 checker 只比候選名集合 ⇒ 回 `Ok(())`。整樹重建相等必須擋下。
    #[test]
    fn adr0074_a3_非候選樣式被改動必須被擋() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let mut execution =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &converted_op(), &control()).unwrap();
        assert_eq!(execution.metric.before, 3);
        assert_eq!(execution.metric.after, 0, "候選數確實下降——這正是掩護");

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
            "候選數雖下降，非候選樣式的改名仍必須被擋住：{verdict:?}"
        );
    }

    /// **`A5` 的紅路徑**：條件 3（不得新增候選）先前無任何測試覆蓋。
    #[test]
    fn adr0074_a5_輸出新增候選必須被擋() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let mut execution =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &converted_op(), &control()).unwrap();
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
        assert!(verdict.is_err(), "輸出不得含輸入沒有的候選：{verdict:?}");
    }

    /// **`A4` 的紅路徑**：來源是 spreadsheet 時必須拒絕，即使 request 宣告 text。
    ///
    /// 覆核者以 production request 對一份 spreadsheet 取得
    /// `exit_code=0`／`status=success`，且輸出 media type 仍寫成 text。
    #[test]
    fn adr0074_a4_spreadsheet來源必須被拒() {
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
        assert!(verdict.is_err(), "request 宣告 text 不等於來源是 text：{verdict:?}");
        assert_eq!(
            verdict.unwrap_err().diagnostic().code.as_str(),
            "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED"
        );
    }

    /// **`A1`（第二輪）的紅路徑，於 ADR-0076 更新**：讀不到的 XML part 必須使修復拒絕。
    ///
    /// 第二輪覆核者以 UTF-16 的 well-formed XML 打穿當時的 sniff。ADR-0076 把處置由
    /// 「fail-closed 的**副作用**」改為**具名的拒絕**——碼自
    /// `REPAIR_PRECONDITION_UNSUPPORTED`（收攏碼）改為
    /// `REPAIR_XML_ENCODING_UNSUPPORTED`，呼叫端因此分得出
    /// 「這份文件用了我不支援的編碼」與「這個操作壞了」。
    #[test]
    fn adr0074_a1r2_讀不到的xml_part必須使修復拒絕() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let mut utf16: Vec<u8> = vec![0xFF, 0xFE];
        for unit in r#"<root name="WW8Num1"/>"#.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        let verdict =
            execute_repair_operation(&content, &styles, &extra_with(vec![utf16]), &converted_op(), &control());
        assert!(
            verdict.is_err(),
            "引用集合不完整就不能支撐任何刪除，必須拒絕整個修復：{verdict:?}"
        );
        let error = verdict.unwrap_err();
        assert_eq!(
            error.diagnostic().code.as_str(),
            "REPAIR_XML_PART_UNREADABLE",
            "裁決 `D-3`：具名拒絕，不是收攏碼"
        );
        assert!(
            error.diagnostic().detail.as_deref().is_some_and(|d| d.contains("extra0.xml")),
            "診斷須指名**哪一個 part**——那是呼叫端唯一能據以行動的訊號：{:?}",
            error.diagnostic().detail
        );
    }

    /// **條件 2「相等」的鑑別性紅路徑**（第二輪 `A3`）。
    ///
    /// 先前那兩個 `a2` 測試在 `subset` 變異下**仍然綠**——不是因為守衛還在，
    /// 而是因為**重建臂替它開火**，而測試不區分是誰報的錯。
    ///
    /// 本測試構造一個 `subset` 與重建**都放行**、只有「相等」抓得到的情形：
    /// 執行路徑只刪掉應刪集合的**真子集**，且輸出是正規序列化的（故重建相等成立）。
    #[test]
    fn adr0074_a3r2_少刪且輸出正規時只有相等抓得到() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");

        // 誠實執行：三個候選全刪。
        let honest =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &converted_op(), &control()).unwrap();
        assert_eq!(honest.metric.after, 0);

        // 偷懶執行：只刪一個，且輸出走同一條 serialize ⇒ 重建相等會成立。
        let (mut xot, document) = parse(&styles, &control()).unwrap();
        let victim = converted_named_style_candidates(&xot, document)
            .into_iter()
            .find(|(_, name)| name == "WW8Num1")
            .map(|(node, _)| node)
            .expect("WW8Num1 必在候選內");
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
            "刪除集合是應刪集合的真子集——`subset` 與重建都放行，只有相等抓得到：{verdict:?}"
        );
        let detail = verdict.unwrap_err().diagnostic().detail.clone().unwrap_or_default();
        assert!(
            detail.contains("missing="),
            "錯誤必須指出**少刪了什麼**，而不是泛稱：{detail}"
        );
    }

    /// **裁決 `E-7`**：`D-3` 的二分只在**語料被諮詢時**成立。
    ///
    /// 候選為空時本函式提前返回，永遠到不了 `D-3` 的拒絕迴圈——於是一份
    /// 「零候選＋帶不可讀 part」的文件走 `REPAIR_METRIC_NOT_IMPROVED`
    /// （無病灶，終止訊號），**不是** `REPAIR_XML_PART_UNREADABLE`（引擎違約）。
    ///
    /// **裁決以文從實**：方向上實作是對的——對一份不可能發生刪除的文件發拒絕，
    /// 是零安全收益的純成本。ADR-0076 的 `D-3` 條文因此加上域限定。
    /// 本測試釘住該行為，使日後的「修正」不會把它改成無條件拒絕。
    ///
    /// 實測後果：操作層的**實際**拒絕面是 9／3,211，不是 10——0.31% 是分類域的上界。
    #[test]
    fn adr0076_e7_零候選時不可讀part不使文件被拒() {
        use crate::package_update::ExtraParts;
        // `office:styles` 內**沒有**任何指紋樣式 ⇒ 候選為空。
        let styles = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}"><office:styles><style:style style:name="MyOwnStyle" style:family="paragraph"/></office:styles></office:document-styles>"#
        ).into_bytes();
        let content = body("<text:p>x</text:p>");
        // 一個宣告為 XML 卻讀不通的 part——若二分無條件成立，它會使整份被拒。
        let unreadable = ExtraParts {
            declared_xml: vec![("Basic/script-lb.xml".to_owned(),
                                Ok(b"<!DOCTYPE library:library><library:library/>".to_vec()))],
            undeclared: Vec::new(),
        };
        let execution =
            execute_repair_operation(&content, &styles, &unreadable, &converted_op(), &control())
                .expect("零候選時不得因不可讀 part 而拒絕整份文件");
        assert_eq!(execution.metric.before, 0, "沒有候選");
        assert_eq!(
            execution.metric.after, 0,
            "度量未改善 ⇒ 由 `G-2` 回 METRIC_NOT_IMPROVED，而非 UNREADABLE"
        );
    }

    /// 反向控制：**有候選**時，同一個不可讀 part **必須**使整份拒絕。
    ///
    /// 沒有這一條，上面那條會被誤讀成「不可讀 part 一律無害」。
    ///
    /// **fixture 路徑的現實性註記**（確認輪覆核者 a 的 `A3` 附帶查獲）：
    /// 這兩條測試的 part 名寫成 `Basic/script-lb.xml`——那是 LibreOffice 的真實檔名，
    /// 但**以該前綴命名的 entry 在 production 走不到這裡**：`inspect_package` 的
    /// `validate_forbidden_part()` 對 `basic/`／`scripts/` 起首者回
    /// `UNSUPPORTED_SCRIPT_PACKAGE`，遠早於 `D-3`。本測試直餵 `ExtraParts`，
    /// 故不受該 gate 影響，**測的行為仍然是對的**；但讀者不應據此以為該路徑
    /// 在端到端上可達。母體實測的 1 份真的走到 `D-3` 者，其巨集在
    /// `Object N/Basic/` 底下——巢狀，未命中那個前綴判斷（`EXP-P7-034`／`-035`）。
    #[test]
    fn adr0076_e7_有候選時同一個part必須使文件被拒() {
        use crate::package_update::ExtraParts;
        let styles = converted_styles("");   // 三個指紋候選
        let content = body("<text:p>x</text:p>");
        let unreadable = ExtraParts {
            declared_xml: vec![("Basic/script-lb.xml".to_owned(),
                                Ok(b"<!DOCTYPE library:library><library:library/>".to_vec()))],
            undeclared: Vec::new(),
        };
        // **入口很重要**：`measure_repair_metric` 的度量是「候選數」，只讀
        // `styles.xml`，**從不諮詢語料**——故它永不拒絕（實測回 `Ok(3)`）。
        // 諮詢語料的是 `execute` 與後置條件。這使 `E-7` 的域限定比裁決所述更窄：
        // 二分成立的路徑不只要「操作需要語料」，還要「**這一次呼叫**會用到它」。
        assert!(
            measure_repair_metric(&converted_op(), &content, &styles, &unreadable, &control())
                .is_ok(),
            "度量路徑不諮詢語料，故不受不可讀 part 影響——此斷言記錄該事實"
        );
        let verdict =
            execute_repair_operation(&content, &styles, &unreadable, &converted_op(), &control());
        let error = verdict.expect_err("有候選時，execute 必須因不可讀 part 而拒絕");
        assert_eq!(error.diagnostic().code.as_str(), "REPAIR_XML_PART_UNREADABLE");
    }

    /// **ADR-0075 的紅路徑，對三個操作各一。**
    ///
    /// 覆核者的 decoy 構造：spreadsheet 主體內巢狀一個 `office:text`。
    /// 舊判準（descendants 內任何位置）全部放行；新判準（`office:body` 直接子節點）
    /// 必須三個都拒。
    /// **第三輪 `A1` 的紅路徑**：位置、基數、family 三條各自釘住。
    ///
    /// 入帳方逐形狀複驗的結果一併釘成測試——包含**兩個舊版其實已經拒**的形狀，
    /// 因為覆核者宣稱它們放行；把它們釘住可防止未來的「修正」把它們放寬。
    /// **ADR-0076 §4 第 2 條**：第四輪的四個構造，全部轉為拒絕。
    ///
    /// 兩位覆核者並行各自查得，入帳方逐形狀複驗成立。舊版對這四個**全部放行**。
    #[test]
    fn adr0076_第四輪的四個構造皆拒() {
        fn wrap(root_open: &str, inner: &str, root_close: &str) -> Vec<u8> {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>{root_open}{inner}{root_close}"#
            ).into_bytes()
        }
        let ns = format!(
            r#" xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}""#
        );
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("外來 root wrapper",
             wrap(&format!("<wrapper{ns}>"), "<office:body><office:text/></office:body>", "</wrapper>")),
            ("body 巢狀於外來包裝層",
             wrap(&format!("<office:document-content{ns}>"),
                  "<wrapper><office:body><office:text/></office:body></wrapper>",
                  "</office:document-content>")),
            ("chart + text 兩個 family 子節點",
             wrap(&format!("<office:document-content{ns}>"),
                  "<office:body><office:chart/><office:text/></office:body>",
                  "</office:document-content>")),
            ("image family（前一版清單漏列）",
             wrap(&format!("<office:document-content{ns}>"),
                  "<office:body><office:image/></office:body>",
                  "</office:document-content>")),
            ("database family（同上）",
             wrap(&format!("<office:document-content{ns}>"),
                  "<office:body><office:database/></office:body>",
                  "</office:document-content>")),
        ];
        for (label, xml) in &cases {
            let (xot, document) = parse(xml, &control()).unwrap();
            let verdict = check_text_body(&xot, document);
            assert!(verdict.is_err(), "{label}：必須拒絕");
        }
        // 反向控制：合法文件仍受理。
        let ok = wrap(&format!("<office:document-content{ns}>"),
                      "<office:body><office:text/></office:body>",
                      "</office:document-content>");
        let (xot, document) = parse(&ok, &control()).unwrap();
        assert!(check_text_body(&xot, document).is_ok(), "合法 text 文件不得被拒");
    }

    /// **裁決 `G-2`／`G-4.3`：後置條件路徑上，語料短少一份的後果鏈。**
    ///
    /// 這條測試是**分路徑遮蔽分析的紅證據**。確認輪覆核者 `B3` 描述的後果鏈
    /// 一度被起草方以「被下游遮蔽、不可達」撤回；第九輪覆核者以**零行程式碼
    /// 修改**重現了它，裁決 `G-2` 判**撤回應予撤回**。
    ///
    /// 機制：後置條件**自己再跑一次 selector**，而該路徑上
    /// (i) control 是 `postcondition_control()` 產生的**全新**時鐘與旗標
    ///     （外部取消在此構造上不可達，唯一可達的控制條件是它自己的 deadline）；
    /// (ii) **集合比較先於重建臂的 `serialize`**，其間沒有任何 `control.check()`。
    /// ⇒ 執行路徑有下游遮蔽，**後置條件路徑沒有**。
    #[test]
    fn adr0076_g2_後置條件語料短少一份即具名失敗() {
        use crate::package_update::ExtraParts;
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);
        // `WW_TextBody` 的唯一引用在一個 undeclared extra part 裡。
        let full = ExtraParts {
            declared_xml: Vec::new(),
            undeclared: vec![br#"<?xml version="1.0"?><r n="WW_TextBody"/>"#.to_vec()],
        };
        let execution =
            execute_repair_operation(&content, &styles, &full, &converted_op(), &control())
                .expect("完整語料下操作應成功");
        // 以**同一份完整語料**驗後置條件：通過。
        verify_repair_postconditions(
            &converted_op(), &content, &styles, &full, &execution, &control(),
        )
        .expect("同一份語料重算 ⇒ 相等 ⇒ 通過");

        // 以**短少那一份**的語料驗同一個輸出：具名失敗，且指出少刪了什麼。
        let short = ExtraParts::default();
        let error = verify_repair_postconditions(
            &converted_op(), &content, &styles, &short, &execution, &control(),
        )
        .expect_err("語料短少一份 ⇒ 重算的應刪集合變大 ⇒ 相等破裂");
        assert_eq!(error.diagnostic().code.as_str(), "REPAIR_POSTCONDITION_FAILED");
        let detail = error.diagnostic().detail.clone().unwrap_or_default();
        assert!(
            detail.contains("missing=") && detail.contains("WW_TextBody"),
            "必須指出**少刪了什麼**，而不是泛稱：{detail}"
        );
    }

    /// **裁決 `G-4.2`：`X3` —— 被引為遮蔽事實者，必須自己有測試。**
    ///
    /// 四個等價登錄的整套論證掛在「selector 回傳後的 `serialize(…, control)?`
    /// 吃同一個 control」。第九輪覆核者實測：把那個 control 換成全新的，
    /// **全部測試零轉紅**——起草方拿一個沒有任何機械守著的守衛，
    /// 去論證另外四條臂不需要機械守著。
    ///
    /// `serialize` 由**三個**修復操作共用，其中兩個 `production: true`，
    /// 故爆炸半徑超出已撤下的那個操作。裁決判為**本輪須修的缺陷**，不是殘餘。
    #[test]
    fn adr0076_g4_serialize與parse的control耦合各有紅路徑() {
        let doc = body("<text:p>x</text:p>");
        let cancelled = control();
        cancelled
            .cancellation_handle()
            .store(true, std::sync::atomic::Ordering::Release);

        // `parse`：預先觸發的 control ⇒ 必得控制碼。
        assert_eq!(
            parse(&doc, &cancelled).unwrap_err().diagnostic().code.as_str(),
            "CANCELLED",
            "`parse` 必須諮詢傳入的 control——`D-3`／`D-4` 的控制條件全靠它流出"
        );

        // `serialize`：同上。先以健康 control 取得一棵樹，再以已取消者序列化。
        let (xot, document) = parse(&doc, &control()).unwrap();
        assert_eq!(
            serialize(&xot, document, &cancelled).unwrap_err().diagnostic().code.as_str(),
            "CANCELLED",
            "`serialize` 必須諮詢傳入的 control——執行路徑的遮蔽論證整條掛在這裡"
        );
    }

    /// **裁決 `G-4.3`：`N4`／`S12` —— selector 對 `content.xml` 的兩條臂。**
    ///
    /// `N4`：把 `parse(content_xml, control)?` 改成靜默略過，335 個測試零轉紅。
    /// 它被吞掉的是**整個 `content.xml` 的語料**，不是一個 extra part。
    /// 文件側的不可達繫於 `check_text_document_family` 留在
    /// `measure_repair_metric_side` 內——**那是別處的一句話，本測試不倚賴它**，
    /// 改以直呼 selector 使該臂必然可達。
    ///
    /// `S12`：把該處的 control 換成全新的，同樣零轉紅。
    #[test]
    fn adr0076_g4_selector對content_xml的兩條臂() {
        use crate::package_update::ExtraParts;
        let styles_bytes = converted_styles("");
        let (styles_xot, styles_doc) = parse(&styles_bytes, &control()).unwrap();

        // `N4`：`content.xml` 讀不通 ⇒ 具名失敗，**不得**靜默略過。
        let error = unreferenced_converted_named_styles(
            &styles_xot, styles_doc,
            b"<!DOCTYPE r><r/>",
            &ExtraParts::default(), &control(),
        ).expect_err("`content.xml` 讀不通必須具名失敗——它是語料的主體");
        assert_eq!(error.diagnostic().code.as_str(), "XML_DTD_FORBIDDEN");

        // `S12`：該處必須諮詢**傳入的** control。
        let cancelled = control();
        cancelled
            .cancellation_handle()
            .store(true, std::sync::atomic::Ordering::Release);
        let error = unreferenced_converted_named_styles(
            &styles_xot, styles_doc,
            &body("<text:p>x</text:p>"),
            &ExtraParts::default(), &cancelled,
        ).expect_err("已取消時 selector 必須立刻停下");
        assert_eq!(error.diagnostic().code.as_str(), "CANCELLED");
    }

    /// **變異普查唯一的存活者**（`cargo-mutants` 27.1.0，2026-08-27）：
    /// `needs_reference_corpus -> true`。
    ///
    /// delta 輪覆核者 a 以 `-> false` 證實生產路徑可被靜默斷開，該向已由
    /// `adr0076_a2_生產路徑必須真的建語料` 釘住。**另一向沒有人測**：
    /// 讓它對**每一個**操作都回 `true`，22 個變異裡它是唯一存活的。
    ///
    /// 那不是安全問題（語料變大只會少刪），但它使這個旗標**存在的唯一理由失效**
    /// ——函式自己的 doc 寫得很清楚：「此旗標存在是為了**不讓它們付這個代價**」。
    /// 對 10,000 個 entry 的封裝，收集全部 entry 不是免費的。
    /// **一個純粹為了省成本而存在的開關，卻沒有任何東西檢查它有在省。**
    #[test]
    fn adr0076_變異普查_needs_reference_corpus只對一個操作為真() {

        assert!(
            RepairOperation::DeleteUnusedConvertedNamedStyles.needs_reference_corpus(),
            "全封裝掃描域是 ADR-0074 §2.3 對這個操作課的"
        );
        // **裁決 `G-4.3`：改由編譯器封閉。**
        //
        // 初版列舉了四個**實例**，漏了 `ExperimentalDropUnusedParagraphStyles`
        // 這個 variant；更要命的是那份列舉**不封閉**——新增一個 `RepairOperation`
        // variant 不會讓任何東西轉紅，測試名這句全稱就靜默變假
        // （第九輪覆核者的 `N9`：加一條 `matches!` 臂，全部測試零轉紅）。
        //
        // 下面的 `match` 是**窮盡**的：新增 variant 會使本檔編不過。
        // 這是 `F-3` 要的那種閉合，而且用的是編譯器既有的窮盡性檢查，**不是新機制**。
        for family in [StyleFamily::Paragraph, StyleFamily::Text] {
            for other in [
                RepairOperation::DeleteUnusedAutomaticStyles { style_family: family },
                RepairOperation::ConvergeDuplicateAutomaticStyles { style_family: family },
                RepairOperation::ExperimentalDropUnusedParagraphStyles { sabotage_part: None },
            ] {
                assert!(
                    !other.needs_reference_corpus(),
                    "{other:?} 只看 `content.xml`——讓它建全封裝語料是白付 O(N) 的代價，\
                     而這個旗標存在的唯一理由就是不讓它付"
                );
            }
        }
        // **窮盡性閘門**：新增 variant 時本 `match` 編不過，強制回來看這條測試。
        fn 每個variant都已被上面涵蓋(op: &RepairOperation) {
            match op {
                RepairOperation::DeleteUnusedAutomaticStyles { .. }
                | RepairOperation::ConvergeDuplicateAutomaticStyles { .. }
                | RepairOperation::ExperimentalDropUnusedParagraphStyles { .. }
                | RepairOperation::RenameConvertedNamedStyles
                | RepairOperation::DeleteUnusedConvertedNamedStyles => {}
            }
        }
        每個variant都已被上面涵蓋(&RepairOperation::DeleteUnusedConvertedNamedStyles);
    }

    /// **delta 輪覆核者 b 的 `A1` 的紅路徑**：carve-out 的 `styles.xml` 半邊。
    ///
    /// §2.1.1 的碑文宣稱 `content.xml`／`styles.xml` 之所以可以被收集層無條件剔除，
    /// 是因為「它們的 token **本來就在**語料裡」。覆核者實測：把 selector 開頭
    /// 併入 `styles.xml` 的那一行整個拿掉，**全工作區 484 個測試零轉紅**，
    /// 而一個只被 `styles.xml` 內部引用的候選會被**實際誤刪**。
    /// 對照組（拿掉 `content.xml` 那一半）轉紅三條——**兩半的覆蓋是 3 : 0**。
    ///
    /// 這與確認輪 `A2` 同型：承重二分的一半沒有任何機械會告訴你有洞。
    /// §4 1(b1) 明文要求為「`content.xml`／`styles.xml` 走另一條路這件事」備紅路徑，
    /// 而既有那條測試斷言的只是**排除確實發生**，不是**另一條路確實存在**。
    #[test]
    fn adr0076_a1_styles內部引用的候選不得被刪() {
        use crate::package_update::ExtraParts;
        // `MyOwnStyle` 以 `style:list-style-name` 指向候選 `WW8Num2`；
        // `content.xml` 與 extra part 都不提它。唯一的引用在 `styles.xml` 內部。
        let styles = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:styles><style:style style:name="WW8Num1" style:family="paragraph"/><text:list-style style:name="WW8Num2"/><style:style style:name="MyOwnStyle" style:family="paragraph" style:list-style-name="WW8Num2"/></office:styles></office:document-styles>"#
        ).into_bytes();
        let content = body("<text:p>x</text:p>");
        let execution = execute_repair_operation(
            &content, &styles, &ExtraParts::default(), &converted_op(), &control(),
        )
        .expect("合法來源不得使操作失敗");
        assert_eq!(execution.metric.before, 2, "候選為 WW8Num1 與 WW8Num2");
        assert_eq!(
            execution.metric.after, 1,
            "`WW8Num2` 的唯一引用在 `styles.xml` 內部——它必須存活。\
             若這裡變成 0，表示 selector 沒有把 `styles.xml` 併入語料，\
             而收集層對它的無條件剔除就失去了契約理由"
        );
        let rewritten = &execution.rewritten[0].1;
        let text = std::str::from_utf8(rewritten).unwrap();
        assert!(text.contains("WW8Num2"), "被引用的候選必須留在輸出裡");
        assert!(!text.contains("WW8Num1"), "零引用的候選仍須被刪——否則本測試恆真");
    }

    /// **`F-1` (b1)：二分結構——一條綠路徑，兩條紅路徑，沒有第三個去向。**
    ///
    /// 綠：宣告為 XML 且讀得通者，其 attribute token **確實進語料**並阻止刪除。
    /// 紅一：payload 根本沒拿到（`ReadFailed`）。紅二：parse 臂拒絕。
    /// **沒有靜默略過臂**——這一句才是 `D-3` 的安全性質，原因分類法從未承載它。
    #[test]
    fn adr0076_f1_b1_二分只有三個去向() {
        use crate::package_update::{ExtraParts, UnreadableReason};
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");

        // 綠：讀得通 ⇒ token 進語料 ⇒ 被它引用的候選活下來。
        let readable = br#"<?xml version="1.0"?><r n="WW8Num1"/>"#.to_vec();
        let execution = execute_repair_operation(
            &content, &styles,
            &ExtraParts { declared_xml: vec![("extra0.xml".to_owned(), Ok(readable))],
                          undeclared: Vec::new() },
            &converted_op(), &control(),
        ).expect("讀得通的宣告 part 不得使操作失敗");
        assert_eq!(execution.metric.before, 3);
        assert_eq!(execution.metric.after, 1, "被其他 part 引用者必須活下來");

        // 紅一：payload 臂。
        let error = execute_repair_operation(
            &content, &styles,
            &ExtraParts { declared_xml: vec![("extra0.xml".to_owned(),
                                              Err(UnreadableReason::ReadFailed))],
                          undeclared: Vec::new() },
            &converted_op(), &control(),
        ).expect_err("payload 拿不到 ⇒ 具名失敗，不得靜默略過");
        assert_eq!(error.diagnostic().code.as_str(), "REPAIR_XML_PART_UNREADABLE");

        // 紅二：parse 臂。
        let error = execute_repair_operation(
            &content, &styles,
            &ExtraParts { declared_xml: vec![("extra0.xml".to_owned(),
                                              Ok(b"<r name=\"WW8Num1\"".to_vec()))],
                          undeclared: Vec::new() },
            &converted_op(), &control(),
        ).expect_err("parse 不通 ⇒ 具名失敗");
        assert_eq!(error.diagnostic().code.as_str(), "REPAIR_XML_PART_UNREADABLE");
    }

    /// **`F-1` (b2)：verbatim 承載，逐碼一列。**
    ///
    /// 表列的是**資訊性引用**——`ADR-0055` §2.1 的 XML 格式群九碼——現行在本路徑
    /// 可達的成員，每列一條紅構造，斷言公開碼與 `detail` 內的**底層碼逐字**。
    ///
    /// **本測試釘的是「現行可達集合逐碼 verbatim」，不是「此外無其他原因」。**
    /// 後者是 `F-1` 撤回的宣稱：那份清單的成員由 `xml.rs` 擁有，不相干的工作即可
    /// 增員，而任何對本處的有界檢查都不會因此變紅——它是鏡像不是封閉物件，
    /// 六次不全皆源於此。故本表對未來新增的碼不涵蓋，且那**不構成失敗**：
    /// wrapper 對任何流出的碼一律照登，是結構性質。
    ///
    /// `XML_LIMIT_*` **刻意不在本表**——依 `F-2` 它們直通，不落本碼；見 (b3)。
    #[test]
    fn adr0076_f1_b2_底層碼逐字進detail() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let deep_ok = br#"<?xml version="1.0"?><r/>"#.to_vec();
        let _ = deep_ok;
        let cases: Vec<(&str, &str, Vec<u8>)> = vec![
            ("raw bytes 非 UTF-8", "XML_ENCODING_UNSUPPORTED", vec![0xFFu8, 0xFE, 0x3C, 0x00]),
            ("declaration 非 UTF-8", "XML_ENCODING_UNSUPPORTED",
             br#"<?xml version="1.0" encoding="ISO-8859-1"?><r/>"#.to_vec()),
            ("DTD", "XML_DTD_FORBIDDEN", br#"<!DOCTYPE r><r/>"#.to_vec()),
            ("XInclude", "XML_EXTERNAL_INPUT_FORBIDDEN",
             br#"<?xml version="1.0"?><r xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="x.xml"/></r>"#.to_vec()),
            ("general entity", "XML_EXTERNAL_INPUT_FORBIDDEN",
             br#"<?xml version="1.0"?><r>&foo;</r>"#.to_vec()),
            ("malformed", "XML_MALFORMED", br#"<r name="WW8Num1""#.to_vec()),
            ("非法 QName", "XML_ILLEGAL_QNAME", br#"<?xml version="1.0"?><a:b:c/>"#.to_vec()),
            ("非法字元", "XML_ILLEGAL_CHARACTER", b"<?xml version=\"1.0\"?><r>\x01</r>".to_vec()),
            ("未繫結前綴", "XML_UNBOUND_PREFIX", br#"<?xml version="1.0"?><p:r/>"#.to_vec()),
            ("重複展開屬性", "XML_DUPLICATE_EXPANDED_ATTRIBUTE",
             br#"<?xml version="1.0"?><r xmlns:a="u" xmlns:b="u" a:x="1" b:x="2"/>"#.to_vec()),
            // **空檔案**即可達——tree parse 段不是理論上的縫。
            ("空 part", "XML_TREE_PARSE_FAILED", Vec::new()),
            ("兩個根元素", "XML_TREE_PARSE_FAILED", br#"<?xml version="1.0"?><a/><b/>"#.to_vec()),
        ];
        let distinct: BTreeSet<&str> = cases.iter().map(|(_, code, _)| *code).collect();
        // **本斷言只約束表自己的基數**（確認輪覆核者 a 的 `B5`）——它**不**保證
        // 「表與 `ADR-0055` §2.1 的九碼相等」，也**不**保證「可達集合恰為九個」。
        // 換掉一列而基數不變不會轉紅。後者本來就不是宣稱（`F-1` 已撤回）。
        assert_eq!(
            distinct.len(),
            9,
            "表自身的基數須為九——與資訊性引用的九碼**逐一相等**由人讀維持，不由本斷言保證：{distinct:?}"
        );

        for (label, expected, bytes) in cases {
            let verdict = execute_repair_operation(
                &content, &styles, &extra_with(vec![bytes]), &converted_op(), &control());
            let error = verdict.expect_err(&format!("{label}：必須具名失敗"));
            assert_eq!(
                error.diagnostic().code.as_str(), "REPAIR_XML_PART_UNREADABLE",
                "{label}：文件側拒絕的公開碼"
            );
            let detail = error.diagnostic().detail.clone().unwrap_or_default();
            assert!(detail.contains(expected),
                    "{label}：`detail` 須逐字帶底層碼 {expected}，實得 {detail:?}");
            assert!(detail.contains("extra0.xml"),
                    "{label}：`detail` 須指名是哪一個 part，實得 {detail:?}");
        }

        // payload 臂也承載原因識別子與 part 名。
        let error = execute_repair_operation(
            &content, &styles,
            &crate::package_update::ExtraParts {
                declared_xml: vec![("Basic/lib.xml".to_owned(),
                                    Err(crate::package_update::UnreadableReason::ReadFailed))],
                undeclared: Vec::new() },
            &converted_op(), &control(),
        ).expect_err("payload 臂");
        let detail = error.diagnostic().detail.clone().unwrap_or_default();
        assert!(detail.contains("ReadFailed") && detail.contains("Basic/lib.xml"), "{detail:?}");
    }

    /// **確認輪 `B3` 的紅路徑**：`D-4` 的無宣稱臂也不得吞掉資源／控制類。
    ///
    /// 它略過的是**文件側**讀不通；預算耗盡不是文件的性質。舊版 `if let Ok`
    /// 兩者一起吞，於是語料靜默短少一份，最後由後置條件以引擎違約的碼浮出。
    #[test]
    fn adr0076_b3_無宣稱臂不得吞掉資源與控制類() {
        use crate::package_update::ExtraParts;
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        // 文件側讀不通 ⇒ 照 `D-4` 略過，不發診斷、不使操作失敗。
        let execution = execute_repair_operation(
            &content, &styles,
            &ExtraParts { declared_xml: Vec::new(),
                          undeclared: vec![b"<r name=\"WW8Num1\"".to_vec()] },
            &converted_op(), &control(),
        ).expect("未宣告為 XML 者讀不通不得使整份拒絕");
        assert_eq!(execution.metric.after, 0, "該 part 的 token 不進語料（無宣稱臂）");

        // 資源上限 ⇒ **直通**，不得被無宣稱臂吞掉。
        let deep = {
            let mut s = String::from(r#"<?xml version="1.0"?>"#);
            for _ in 0..300 { s.push_str("<a>"); }
            for _ in 0..300 { s.push_str("</a>"); }
            s.into_bytes()
        };
        let execution = execute_repair_operation(
            &content, &styles,
            &ExtraParts { declared_xml: Vec::new(), undeclared: vec![deep] },
            &converted_op(), &control(),
        ).expect("超出深度上限的**未宣告** part 是文件性質 ⇒ 照 `D-4` 略過，不得使整份失敗");
        assert_eq!(execution.metric.after, 0, "該 part 的 token 不進語料");

        // **直餵抽出的處置函式**——端到端構造需要「預算在這一臂的 parse 途中到期」，
        // 那是時間相依的（`F-5` 2）。起草方一度以「預先取消的 control」寫端到端斷言，
        // 而那個構造在更早的 `parse(content_xml)` 就失敗了，**驗到的是代理不是宣稱**。
        let healthy = control();
        assert!(
            undeclared_part_failure(PackageError::code("XML_MALFORMED"), &healthy).is_ok(),
            "文件側失敗＋預算健在 ⇒ 略過，本臂不承載宣稱"
        );
        // `XML_LIMIT_*` **刻意不直通**（delta 輪覆核者 a 的 `B1`）：巢狀深度是文件的性質，
        // 而 `D-4` 的條文對文件側失敗寫的是「讀不通即略過」。
        assert!(
            undeclared_part_failure(PackageError::code("XML_LIMIT_DEPTH"), &healthy).is_ok(),
            "資源**上限**是文件性質，本臂照 `D-4` 略過——只有控制類才直通"
        );
        // **裁決 `G-1.3` 課的兩列**：控制類碼 ＋ **健康**的 control ⇒ 必須直通。
        //
        // 這正是 §4 判準 1(b3) 對姊妹函式 `declared_xml_parse_failure` 已有、
        // 對本函式**漏做**的那兩列。變異普查的 `U01`（把第一臂關掉）在既有 335 個
        // 測試下全綠；這兩行使它必然轉紅，同時一併殺掉 `U04`
        // （把直通類縮成只剩 `Cancelled`——`DEADLINE_EXCEEDED` 那一列擋掉它）。
        //
        // **為什麼不是等價變異**（裁決 `G-1.1`）：登錄簿的域是本 ADR **自課的
        // 驗收形式**（直餵抽出函式、決定性紅路徑），不是生產路徑可達性。
        // 一個能被自課形式內的廉價測試殺掉的變異，是**缺一條測試**，不是等價變異。
        for code in ["CANCELLED", "DEADLINE_EXCEEDED"] {
            assert_eq!(
                undeclared_part_failure(PackageError::code(code), &healthy)
                    .unwrap_err().diagnostic().code.as_str(),
                code,
                "控制類碼必須原樣直通，與當下 control 是否健康無關"
            );
        }

        // **與碼名無關的那一半**：謂詞認不出的碼（此處以文件側碼代表），
        // 若預算其實已耗盡，仍須直通而非靜默略過。
        let cancelled = control();
        cancelled
            .cancellation_handle()
            .store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(
            undeclared_part_failure(PackageError::code("XML_MALFORMED"), &cancelled)
                .unwrap_err().diagnostic().code.as_str(),
            "CANCELLED",
            "預算耗盡時不得靜默略過——這一條與碼名無關，故不受命名慣例漂移影響"
        );
    }

    /// **`F-1` (b3)：資源與控制類不入文件側拒絕域（裁決 `F-2` 的 α）。**
    ///
    /// 舊版把 `parse()` 流出的**每一個**錯誤一律改標，於是同一個文件性質
    /// （深巢狀）依所在 part 得 exit 4 或 5——`ADR-0055` §3.2.1 稱這種不一致
    /// 「任何讀者都無法辯護」，而它在此原樣重現；控制類更被改標成一句假話
    /// （「the parser rejected it」），且 `CANCELLED` 的 `retryable: true` 被翻成 `false`。
    #[test]
    fn adr0076_f1_b3_資源與控制類直通() {
        use crate::package_update::{ExtraParts, UnreadableReason};
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");

        // 1. 深度上限：端到端，決定性構造。
        let deep = {
            let mut s = String::from(r#"<?xml version="1.0"?>"#);
            for _ in 0..300 { s.push_str("<a>"); }
            for _ in 0..300 { s.push_str("</a>"); }
            s.into_bytes()
        };
        let error = execute_repair_operation(
            &content, &styles, &extra_with(vec![deep]), &converted_op(), &control())
            .expect_err("超出深度上限必須失敗");
        assert_eq!(error.diagnostic().code.as_str(), "XML_LIMIT_DEPTH",
                   "資源條件必須直通，不得改標為操作面的碼");
        assert_eq!(error.diagnostic().part.as_deref(), Some("extra0.xml"),
                   "`enforce_limit()` 寫死 content.xml；直通時必須補上真正的 part");

        // 2. 單 entry 上限：payload 臂，與 `content.xml` 走 `read_part()` 時同碼。
        let error = execute_repair_operation(
            &content, &styles,
            &ExtraParts { declared_xml: vec![("Big.xml".to_owned(),
                Err(UnreadableReason::ResourceLimit { actual: 9, allowed: 8 }))],
                undeclared: Vec::new() },
            &converted_op(), &control(),
        ).expect_err("超出單 entry 上限必須失敗");
        assert_eq!(error.diagnostic().code.as_str(), "LIMIT_ENTRY_SIZE_EXCEEDED");
        assert_eq!(error.diagnostic().part.as_deref(), Some("Big.xml"));
        assert_eq!(error.diagnostic().actual, Some(9));
        assert_eq!(error.diagnostic().allowed, Some(8));
        // `limit` 欄位名會序列化進協定輸出（delta 輪覆核者 b 的 `B6`：改掉它零轉紅）。
        // 與 `inspect.rs` 的既有慣例一致：宣告大小用 `entryUncompressedBytes`、
        // 串流實際量用 `entryActualUncompressedBytes`。
        assert_eq!(
            error.diagnostic().limit.as_deref(),
            Some("entryUncompressedBytes")
        );

        // 3／4. deadline 與取消：直餵抽出的重映函式。
        //
        // **為什麼不是端到端**：要讓 deadline 在**單一 part 的 parse 途中**到期
        // 才會走到被改標的那次 check（迴圈頂端那次一直是直通的），
        // 而那需要時間相依構造——永久測試不收 flake。裁決 `F-5` 2 登錄此事。
        for code in ["DEADLINE_EXCEEDED", "CANCELLED"] {
            let passed = declared_xml_parse_failure(
                "Big.xml", PackageError::new(Diagnostic::error(code)));
            assert_eq!(passed.diagnostic().code.as_str(), code,
                       "控制類必須原樣放行——蓋掉它等於告訴呼叫端「文件讀不了」");
            // `part` 是 **core 層**的性質。協定面對控制類**不附 diagnostic**
            // （`ADR-0055` §3.5），故本斷言不是協定面的宣稱。
            assert_eq!(passed.diagnostic().part.as_deref(), Some("Big.xml"));
        }

        // 反向控制：格式類**仍然**改標，否則上面四條會被一個無條件直通滿足。
        let relabelled = declared_xml_parse_failure(
            "Big.xml", PackageError::new(Diagnostic::error("XML_MALFORMED")));
        assert_eq!(relabelled.diagnostic().code.as_str(), "REPAIR_XML_PART_UNREADABLE");
    }

    /// **裁決 `D-3` vs `D-4`**：同一段格式錯誤的 bytes，處置由**manifest 怎麼宣告它**
    /// 決定——這是整個契約的樞紐。
    ///
    /// ADR-0076 初版把「格式錯誤的 UTF-8 part 一律忽略」寫成 fail-open 界限。
    /// 裁決指出那個域**過窄**（第五輪 b-`A3`）：宣告為 XML 者忽略即誤刪。
    #[test]
    fn adr0076_同一段bytes的處置由manifest宣告決定() {
        use crate::package_update::ExtraParts;
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let malformed = b"<root name=\"WW8Num1\"".to_vec(); // 未閉合

        // `D-3`：manifest 說它是 XML ⇒ 讀不通 ⇒ **整個操作具名拒絕**。
        let declared = ExtraParts {
            declared_xml: vec![("extra0.xml".to_owned(), Ok(malformed.clone()))],
            undeclared: Vec::new(),
        };
        let verdict =
            execute_repair_operation(&content, &styles, &declared, &converted_op(), &control());
        let error = verdict.expect_err("宣告為 XML 而讀不通 ⇒ 必須拒絕");
        assert_eq!(error.diagnostic().code.as_str(), "REPAIR_XML_PART_UNREADABLE");

        // `D-4`：manifest 沒說它是 XML ⇒ 略過，**不使整份拒絕**，且不承載宣稱。
        let undeclared = ExtraParts {
            declared_xml: Vec::new(),
            undeclared: vec![malformed],
        };
        let execution =
            execute_repair_operation(&content, &styles, &undeclared, &converted_op(), &control())
                .expect("未宣告為 XML 者讀不通不得使整份拒絕");
        assert_eq!(
            execution.metric.after, 0,
            "該 part 內的引用不進語料——**此臂不承載完整性宣稱**（`D-4`）"
        );
    }

    /// **裁決 `D-4` 的單調性**：未宣告為 XML 但讀得通者**納入**語料，
    /// 於是「零引用」集合只縮不脹 ⇒ 多掃只會**少刪**，永不誤刪。
    #[test]
    fn adr0076_無宣稱臂讀得通者仍納入語料() {
        use crate::package_update::ExtraParts;
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let hidden = br#"<?xml version="1.0"?><r n="WW8Num1"/>"#.to_vec();
        let execution = execute_repair_operation(
            &content, &styles,
            &ExtraParts { declared_xml: Vec::new(), undeclared: vec![hidden] },
            &converted_op(), &control(),
        ).unwrap();
        assert_eq!(
            execution.metric.after, 1,
            "讀得通就納入——多掃只會少刪。此臂無宣稱，但不代表它不作用"
        );
    }

    #[test]
    fn adr0075r3_family判準的位置與基數() {
        fn doc(body_inner: &str) -> Vec<u8> {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:automatic-styles/>{body_inner}</office:document-content>"#
            )
            .into_bytes()
        }
        let cases = [
            ("誠實 text 文件", "<office:body><office:text/></office:body>", true),
            // **本項是第三輪 A1 的核心**：舊版放行。
            ("一個 body、兩個 family 子節點",
             "<office:body><office:spreadsheet/><office:text/></office:body>", false),
            ("兩個 body", "<office:body><office:spreadsheet/></office:body><office:body><office:text/></office:body>", false),
            ("巢狀 body", "<office:body><office:spreadsheet><office:body><office:text/></office:body></office:spreadsheet></office:body>", false),
            ("body 無 family 子節點", "<office:body/>", false),
            ("spreadsheet", "<office:body><office:spreadsheet/></office:body>", false),
        ];
        for (label, inner, expect_ok) in cases {
            let (xot, document) = parse(&doc(inner), &control()).unwrap();
            let verdict = check_text_body(&xot, document);
            assert_eq!(
                verdict.is_ok(),
                expect_ok,
                "{label}：期待 {}，實得 {:?}",
                if expect_ok { "受理" } else { "拒絕" },
                verdict.as_ref().err().map(|e| e.diagnostic().detail.clone())
            );
        }
    }

    #[test]
    fn adr0075_decoy_office_text的spreadsheet三個操作皆拒() {
        let decoy = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:automatic-styles/><office:body><office:spreadsheet><office:text/></office:spreadsheet></office:body></office:document-content>"#
        )
        .into_bytes();
        let styles = converted_styles("");

        for (label, op) in [
            ("converted_named", converted_op()),
            ("delete", RepairOperation::DeleteUnusedAutomaticStyles {
                style_family: StyleFamily::Paragraph,
            }),
            ("converge", RepairOperation::ConvergeDuplicateAutomaticStyles {
                style_family: StyleFamily::Paragraph,
            }),
        ] {
            let verdict = measure_repair_metric(&op, &decoy, &styles, &crate::package_update::ExtraParts::default(), &control());
            assert!(verdict.is_err(), "{label}：decoy 必須被拒");
            assert_eq!(
                verdict.unwrap_err().diagnostic().code.as_str(),
                "REPAIR_DOCUMENT_FAMILY_UNSUPPORTED",
                "{label}"
            );
        }
    }

    /// 反向控制：合法的 text 文件**必須仍被接受**——否則是誤收縮。
    #[test]
    fn adr0075_合法text文件仍被接受() {
        let doc = body("<text:p>x</text:p>");
        let styles = converted_styles("");
        for (label, op) in [
            ("converted_named", converted_op()),
            ("delete", RepairOperation::DeleteUnusedAutomaticStyles {
                style_family: StyleFamily::Paragraph,
            }),
        ] {
            let verdict = measure_repair_metric(&op, &doc, &styles, &crate::package_update::ExtraParts::default(), &control());
            assert!(verdict.is_ok(), "{label}：合法 text 文件不得被拒：{verdict:?}");
        }
    }

    /// `office:body` 缺席 ⇒ 拒。存在性判準對此為真（有 `office:text` 就好），
    /// 結構位置判準為假。
    #[test]
    fn adr0075_body缺席時拒絕() {
        let no_body = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:automatic-styles><office:text/></office:automatic-styles></office:document-content>"#
        )
        .into_bytes();
        let styles = converted_styles("");
        let verdict = measure_repair_metric(&converted_op(), &no_body, &styles, &crate::package_update::ExtraParts::default(), &control());
        assert!(verdict.is_err(), "office:body 缺席必須拒");
    }

    #[test]
    fn adr0074_後置條件擋住未宣告的part被重寫() {
        let styles = converted_styles("");
        let content = body("<text:p>x</text:p>");
        let mut execution =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &converted_op(), &control()).unwrap();
        // 偽造：多重寫一個未宣告的 part。
        execution
            .rewritten
            .push(("content.xml".to_owned(), content.clone()));
        let verdict = verify_repair_postconditions(&converted_op(), &content, &styles, &crate::package_update::ExtraParts::default(), &execution, &control());
        assert!(verdict.is_err(), "重寫 styles.xml 以外的 part 必須被擋");
    }

    /// 「無事可做」必須是**終止訊號**，不是後置條件違反。
    ///
    /// 第一版在後置條件裡加了「至少刪一個」，於是 3/3 份候選全被引用的真實文件
    /// 被回報成 `REPAIR_POSTCONDITION_FAILED`（引擎違約）——**把「這份文件很乾淨」
    /// 講成「工具壞了」**。度量改善由 `G-2` 於本函式之後判定。
    #[test]
    fn adr0074_全部被引用時後置條件仍通過() {
        let styles = converted_styles("");
        let content = body(
            r#"<text:p text:style-name="WW8Num1"><text:span text:style-name="WW_TextBody" text:class-names="WW8Num2">x</text:span></text:p>"#,
        );
        let execution =
            execute_repair_operation(&content, &styles, &crate::package_update::ExtraParts::default(), &converted_op(), &control()).unwrap();
        assert_eq!(execution.metric.before, execution.metric.after, "一個都刪不掉");
        let verdict = verify_repair_postconditions(&converted_op(), &content, &styles, &crate::package_update::ExtraParts::default(), &execution, &control());
        assert!(verdict.is_ok(), "無事可做不是後置條件違反：{verdict:?}");
    }

    #[test]
    fn adr0074_巢狀於定義子樹內的style不是側邊欄條目() {
        let styles = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><office:document-styles xmlns:office="{OFFICE_NAMESPACE}" xmlns:style="{STYLE_NAMESPACE}" xmlns:text="{TEXT_NAMESPACE}"><office:styles><text:list-style style:name="Outer"><style:style style:name="WW8Num9" style:family="paragraph"/></text:list-style></office:styles></office:document-styles>"#
        )
        .into_bytes();
        let content = body("<text:p>x</text:p>");
        let before =
            measure_repair_metric(&converted_op(), &content, &styles, &crate::package_update::ExtraParts::default(), &control()).unwrap();
        assert_eq!(before, 0, "只取 office:styles 直下子節點，不遞迴");
    }


    // ================================================================
    // `G7` 原型的 fixture（裁決 `AI-5.4`；逐項出自八份覆核報告的具名構造）
    // 每一項紅綠兩案。清單與期望見 `probes/2026-08-29k-g7-prototype/README.md` §3。
    // ================================================================

    fn rename_op() -> RepairOperation {
        RepairOperation::RenameConvertedNamedStyles
    }

    fn extra_with_undeclared(bytes: Vec<u8>) -> crate::package_update::ExtraParts {
        let mut extra = crate::package_update::ExtraParts::default();
        extra.undeclared.push(bytes);
        extra
    }

    /// `F1`（`ae-A1`）：未宣告為 XML、**解析不通**、bytes 含目標名的 entry。
    ///
    /// **綠**：`P2′` 拒絕。**紅（結局位元不隨預算翻轉）**：同一份 bytes 換成
    /// 巢狀 300 層（解析與否依 `max_xml_depth` 而定），拒絕**不變**——
    /// 因為 `P2′` 在任何解析之前對 raw bytes 求值。
    #[test]
    fn g7原型_f1_表外entry含目標名即拒且不依賴解析成敗() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);

        let unparseable = extra_with_undeclared(b"\x00\x01WW8Num1 not xml at all".to_vec());
        let verdict =
            execute_repair_operation(&content, &styles, &unparseable, &rename_op(), &control());
        assert!(verdict.is_err(), "F1 綠案：表外 entry 含目標名必須拒");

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
            "F1 紅案：巢狀 300 層的同一份 bytes 也必須拒——結局位元不得隨 `max_xml_depth` 翻轉"
        );

        let clean = extra_with_undeclared(b"nothing to see here".to_vec());
        let verdict =
            execute_repair_operation(&content, &styles, &clean, &rename_op(), &control());
        assert!(verdict.is_ok(), "不含目標名的表外 entry 不得使操作被拒");
    }

    /// `F2`（`af-A2`）：needle 是 **UTF-8**。非 UTF-8 編碼者為登錄之漏拒方向。
    #[test]
    fn g7原型_f2_needle為utf8_utf16表外entry是登錄的漏拒方向() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);

        let utf8 = extra_with_undeclared("WW8Num1".as_bytes().to_vec());
        assert!(
            execute_repair_operation(&content, &styles, &utf8, &rename_op(), &control()).is_err(),
            "F2 綠案：UTF-8 needle 必須命中"
        );

        let utf16: Vec<u8> = "WW8Num1".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(
            execute_repair_operation(&content, &styles, &extra_with_undeclared(utf16), &rename_op(), &control())
                .is_ok(),
            "F2 紅案：UTF-16 不命中——這是 `Y10` 登錄的**漏拒**方向，不是缺陷"
        );
    }

    /// `F3`（`aa-A1`）：同一 `(QName, family)` 下兩個同名宣告 ⇒ `P1` 拒。
    #[test]
    fn g7原型_f3_重複宣告使p1拒絕() {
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
        assert!(verdict.is_err(), "F3：同名的兩個宣告必須使 `P1` 拒絕");
    }

    /// `F4`（裁決 `AH-4.2` 的行為示例／`z-A1`）：paragraph 與 list 各一個同名者。
    ///
    /// **該示例對本操作不可達**——`P1` 先拒。`ADR-0079` §2.3 末段已登錄此事。
    #[test]
    fn g7原型_f4_跨宣告種類同名亦由p1拒絕() {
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
        assert!(verdict.is_err(), "F4：跨宣告種類同名必須使 `P1` 拒絕");
    }

    /// `F5`（`ac-A4`）：單值載體上含空白的值 ⇒ **整值比較**，不切分。
    #[test]
    fn g7原型_f5_單值載體整值比較不切分() {
        let styles = converted_styles("");
        // `text:p@text:style-name` 是單值載體。值為 `WW8Num1 x`：切分會命中
        // 第一個 token，整值比較不會。
        let content = body(r#"<text:p text:style-name="WW8Num1 x">y</text:p><text:p text:style-name="WW8Num1">z</text:p>"#);
        let execution = execute_repair_operation(
            &content,
            &styles,
            &crate::package_update::ExtraParts::default(),
            &rename_op(),
            &control(),
        )
        .expect("F5：本輸入不應被拒");
        let rewritten = execution
            .rewritten
            .iter()
            .find(|(name, _)| name == "content.xml")
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
            .expect("content.xml 必在重寫表內");
        assert!(
            rewritten.contains(r#"text:style-name="WW8Num1 x""#),
            "F5：單值載體上含空白的值不得被部分改寫，實際輸出：{rewritten}"
        );
    }

    /// `F6`（`ab-A3`）：新名不出自 §2.3 的述詞 ⇒ 後置條件開火。
    #[test]
    fn g7原型_f6_錯名指派使後置條件開火() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);
        let extra = crate::package_update::ExtraParts::default();
        let mut execution =
            execute_repair_operation(&content, &styles, &extra, &rename_op(), &control())
                .expect("綠案必須成功");
        assert!(
            verify_repair_postconditions(&rename_op(), &content, &styles, &extra, &execution, &control())
                .is_ok(),
            "F6 綠案：未經竄改的輸出必須通過後置條件"
        );
        for (name, bytes) in &mut execution.rewritten {
            if name == "styles.xml" {
                let tampered = String::from_utf8_lossy(bytes).replace("ConvertedStyle", "Zz");
                *bytes = tampered.into_bytes();
            }
        }
        assert!(
            verify_repair_postconditions(&rename_op(), &content, &styles, &extra, &execution, &control())
                .is_err(),
            "F6 紅案：新名不出自 §2.3 的述詞時後置條件必須開火"
        );
    }


    /// 判準 2 的紅路徑：後置條件 1（重寫表不得逸出宣告集合）。
    #[test]
    fn g7原型_後置條件1紅路徑_重寫未宣告的part() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);
        let extra = crate::package_update::ExtraParts::default();
        let mut execution =
            execute_repair_operation(&content, &styles, &extra, &rename_op(), &control()).unwrap();
        execution
            .rewritten
            .push(("meta.xml".to_owned(), b"<x/>".to_vec()));
        assert!(
            verify_repair_postconditions(&rename_op(), &content, &styles, &extra, &execution, &control())
                .is_err(),
            "後置條件 1：重寫未宣告的 part 必須被擋"
        );
    }

    /// 判準 2 的紅路徑：後置條件 2（輸出須等於自輸入重算之樹）。
    #[test]
    fn g7原型_後置條件2紅路徑_輸出被竄改() {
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
            verify_repair_postconditions(&rename_op(), &content, &styles, &extra, &execution, &control())
                .is_err(),
            "後置條件 2：輸出被竄改必須被擋"
        );
    }

    /// 判準 2 的紅路徑：後置條件 3（response 須帶正確的改名對）。
    ///
    /// **本條在檢核點二之前無法行使**——`RepairExecution` 沒有承載它的欄位。
    /// 該欄位是檢核點二補上的；本測試即該缺口關閉的紅證據。
    #[test]
    fn g7原型_後置條件3紅路徑_response的改名對被抽掉或改錯() {
        let styles = converted_styles("");
        let content = body(r#"<text:p text:style-name="WW8Num1">x</text:p>"#);
        let extra = crate::package_update::ExtraParts::default();
        let execution =
            execute_repair_operation(&content, &styles, &extra, &rename_op(), &control()).unwrap();
        assert!(
            !execution.renamed.is_empty(),
            "綠案：response 必須帶改名對"
        );
        assert!(
            verify_repair_postconditions(&rename_op(), &content, &styles, &extra, &execution, &control())
                .is_ok(),
            "綠案必須通過"
        );

        let mut stripped = execution.clone();
        stripped.renamed.clear();
        assert!(
            verify_repair_postconditions(&rename_op(), &content, &styles, &extra, &stripped, &control())
                .is_err(),
            "後置條件 3 紅案一：抽掉改名對必須被擋"
        );

        let mut wrong = execution.clone();
        wrong.renamed[0].new_name = "SomethingElse".to_owned();
        assert!(
            verify_repair_postconditions(&rename_op(), &content, &styles, &extra, &wrong, &control())
                .is_err(),
            "後置條件 3 紅案二：改名對的新名與實際不符必須被擋"
        );

        let mut resited = execution.clone();
        resited.renamed[0].site = "styles.xml|bogus|paragraph|0".to_owned();
        assert!(
            verify_repair_postconditions(&rename_op(), &content, &styles, &extra, &resited, &control())
                .is_err(),
            "後置條件 3 紅案三：宣告站點鍵錯誤必須被擋"
        );
    }

}
