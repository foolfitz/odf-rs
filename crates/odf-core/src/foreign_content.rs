//! ADR-0038：extended conformance 的外來內容過濾。
//!
//! ODF 自 1.2 起定義**兩個**一致性類別，後者明文允許外來（非 ODF 命名空間的）
//! 元素與屬性。`extended-odf` 的判定即「把外來內容移除後，其餘部分是否通過
//! 同一份鎖定 schema」。
//!
//! **過濾只發生在驗證路徑的記憶體副本上**——任何 part 都不因驗證而被改寫。
//!
//! 規則見 ADR-0038 §2.2.1，逐項移植自參考實作
//! （`ForeignContentFilter.java`）。**命名空間集合則刻意與參考實作不同**
//! （§2.3.1）：本檔自鎖定 schema 導出，不把 schema 自己定義的
//! `anim:`／`math:` 判為外來。

use std::collections::BTreeSet;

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

/// ODF 文件詞彙的命名空間（ADR-0038 §2.3／§2.3.1）。
///
/// 自 `schemas/odf/<version>/*.rng` 導出：其 `xmlns:*` 宣告與
/// `name="prefix:local"` 所能指名的全部命名空間，**加上** `xml`
/// （依 XML 規範恆綁定，不以 `xmlns:` 宣告出現），**減去** RelaxNG 文法
/// 自身的 `http://relaxng.org/ns/structure/1.0`（那是文法的語言，不是文件詞彙）。
///
/// 完備性由 `adr0038_命名空間清單與schema_lock各版本雙向相等` 動態枚舉鎖定版本斷言。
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

/// 依 ODF 1.2 part 1 §3.17「不含字元資料」的元素——進入它們時**重設**段落
/// 祖先旗標，使其下的外來元素預設丟棄內容（ADR-0038 §2.2.1 第 3 點）。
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
    // 無前綴的屬性其命名空間為空字串——它屬於所在元素，永遠不是外來的。
    namespace.is_empty() || ODF_NAMESPACES.contains(&namespace)
}

fn element_name(xot: &Xot, node: Node) -> Option<(String, String)> {
    xot.element(node).map(|element| {
        let (local, namespace) = xot.name_ns_str(element.name());
        (namespace.to_owned(), local.to_owned())
    })
}

/// 外來元素的處置決定。
struct ForeignElement {
    node: Node,
    /// 內容是否保留並提升到原位置的父層（ADR-0038 §2.2.1 第 2 點）。
    keep_content: bool,
}

/// **兩階段**：先唯讀決策，再套用。
///
/// 不能邊走邊改：`xot` 的 `insert_before`／`remove` 會**合併相鄰文字節點**
/// 並釋放其中一個，使先前收集的兄弟節點 id 失效（存取即
/// `Try to access a freed node`）。決策只依賴祖先關係，而祖先關係不因這些
/// 改動而變，故分階段是安全的；被釋放的一律是文字節點，決策清單裡只有元素。
struct Filter<'a> {
    control: &'a ExecutionControl,
    elements: u64,
    attributes: u64,
    namespaces: BTreeSet<String>,
    foreign: Vec<ForeignElement>,
    strip: Vec<Node>,
}

impl Filter<'_> {
    /// 階段一（唯讀）：走訪並收集決定。`paragraph_ancestor` 自父層繼承。
    fn decide(&mut self, xot: &Xot, parent: Node, paragraph_ancestor: bool) -> Result<()> {
        self.control.check()?;
        for child in xot.children(parent) {
            let Some((namespace, local)) = element_name(xot, child) else {
                continue; // text／comment／PI：保留
            };
            if is_odf_namespace(&namespace) {
                if xot.attributes(child).iter().any(|(name, _)| {
                    let (_, attribute_namespace) = xot.name_ns_str(name);
                    !is_odf_namespace(attribute_namespace)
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
                // 未帶該屬性：ODF ≥ 1.2 依段落祖先決定。
                None => paragraph_ancestor,
            };
            if keep_content {
                // 外來元素**不**推進段落祖先堆疊（它不會被輸出），故沿用同一旗標。
                self.decide(xot, child, paragraph_ancestor)?;
            }
            // 內容丟棄時不下探——被丟棄的子樹內不計數、不回報（§2.2.1 第 4 點）。
            self.foreign.push(ForeignElement {
                node: child,
                keep_content,
            });
        }
        Ok(())
    }

    /// 階段二：套用。外來元素**反向**處理，使巢狀者先於其祖先完成。
    fn apply(&mut self, xot: &mut Xot) -> Result<()> {
        for node in std::mem::take(&mut self.strip) {
            self.strip_foreign_attributes(xot, node);
        }
        for entry in std::mem::take(&mut self.foreign).into_iter().rev() {
            if entry.keep_content {
                // 逐一取 first_child：`insert_before` 可能合併並釋放剛移動的
                // 文字節點，故不可預先收集清單。每輪必減少一個子節點，會終止。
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
                (!is_odf_namespace(namespace)).then(|| (name, namespace.to_owned()))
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

/// 濾除的結果。
pub struct Filtered {
    /// 濾除後的 XML。**`None` 代表什麼都沒濾**——此時呼叫端必須沿用原字串，
    /// 不得使用序列化來回的結果（ADR-0038 §2.2.1 末段）。
    pub xml: Option<String>,
    pub counts: FilteredForeign,
}

/// 依 ADR-0038 §2.2.1 濾除外來內容。
///
/// **不含外來內容時回 `xml: None`**，使 `extended-odf` 對這類文件與
/// `strict-odf` 逐項相同——序列化來回本身不會成為判定差異的來源。
pub fn filter_foreign_content(xml: &str, control: &ExecutionControl) -> Result<Filtered> {
    let mut xot = Xot::new();
    let document = xot
        .parse(xml)
        .map_err(|_| filter_error("XML_TREE_PARSE_FAILED"))?;

    let mut filter = Filter {
        control,
        elements: 0,
        attributes: 0,
        namespaces: BTreeSet::new(),
        foreign: Vec::new(),
        strip: Vec::new(),
    };

    // §2.2.1 第 5 點：文件元素本身永不移除。故自 root **之內**開始，
    // 並單獨處理 root 的外來屬性。
    let Some(root) = xot.document_element(document).ok() else {
        return Err(filter_error("XML_TREE_PARSE_FAILED"));
    };
    let root_is_paragraph = element_name(&xot, root).is_some_and(|(namespace, local)| {
        namespace == TEXT_NAMESPACE && (local == "p" || local == "h")
    });
    if xot.attributes(root).iter().any(|(name, _)| {
        let (_, namespace) = xot.name_ns_str(name);
        !is_odf_namespace(namespace)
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
        filter_foreign_content(xml, &control()).expect("濾除必須成功")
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

    /// 取 `<text:p>…</text:p>` 之間的內容。
    ///
    /// 不對整份字串做子字串搜尋——`office:body` 本身就含 `b`，
    /// 那種斷言會因為無關的地方而通過或失敗。
    fn paragraph_text(xml: &str) -> String {
        let start = xml.find("<text:p>").expect("有段落") + "<text:p>".len();
        let end = xml[start..].find("</text:p>").expect("段落有結尾");
        xml[start..start + end].to_owned()
    }

    fn document(body: &str) -> String {
        format!(
            "{HEADER}<office:body><office:text>{body}</office:text></office:body></office:document-content>"
        )
    }

    /// ADR-0038 §2.2.1 末段：**未濾除任何東西時不重新序列化**。
    ///
    /// 這條使「不含外來內容的文件，兩個 profile 判定逐項相同」成為構造性質，
    /// 而不是需要另行驗證的巧合。
    #[test]
    fn adr0038_無外來內容時不重新序列化() {
        let xml = document("<text:p>plain</text:p>");
        let filtered = filter(&xml);
        assert!(filtered.xml.is_none(), "沒濾到東西就不該產生新字串");
        assert!(filtered.counts.is_empty());
    }

    /// 外來**屬性**被移除並計數；元素本身保留。
    #[test]
    fn adr0038_外來屬性被移除並計數() {
        let xml = document(r#"<text:p loext:marker-style-name="M1">x</text:p>"#);
        let filtered = filter(&xml);
        let output = filtered.xml.expect("有濾到東西");
        assert!(!output.contains("marker-style-name"), "{output}");
        assert_eq!(paragraph_text(&output), "x", "元素與其內容都不受影響");
        assert_eq!(filtered.counts.attributes, 1);
        assert_eq!(filtered.counts.elements, 0);
        assert_eq!(
            filtered.counts.namespaces,
            vec!["urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0".to_owned()]
        );
    }

    /// §2.2.1 第 2 點：**段落祖先下**的外來元素，其內容被提升保留。
    #[test]
    fn adr0038_段落內的外來元素內容被提升() {
        let xml = document("<text:p>a<loext:wrap>b</loext:wrap>c</text:p>");
        let output = filter(&xml).xml.expect("有濾到東西");
        assert!(!output.contains("loext:wrap"), "{output}");
        assert_eq!(paragraph_text(&output), "abc", "內容必須被提升並保留");
    }

    /// §2.2.1 第 2 點：**無段落祖先**時，外來元素的內容整棵丟棄。
    #[test]
    fn adr0038_非段落脈絡的外來元素內容被丟棄() {
        let xml = document("<loext:block><text:p>gone</text:p></loext:block>");
        let output = filter(&xml).xml.expect("有濾到東西");
        assert!(!output.contains("loext:block"), "{output}");
        assert!(!output.contains("gone"), "無段落祖先時內容應丟棄：{output}");
    }

    /// `office:process-content` 覆蓋段落祖先的預設，**兩個方向都要**。
    #[test]
    fn adr0038_process_content屬性覆蓋預設() {
        // true：無段落祖先也保留內容
        let keep = document(
            r#"<loext:block office:process-content="true"><text:p>kept</text:p></loext:block>"#,
        );
        let output = filter(&keep).xml.expect("有濾到東西");
        assert!(!output.contains("loext:block"), "{output}");
        assert_eq!(
            paragraph_text(&output),
            "kept",
            "`true` 使無段落祖先也保留內容"
        );

        // false：有段落祖先也丟棄內容
        let drop =
            document(r#"<text:p>a<loext:w office:process-content="false">b</loext:w>c</text:p>"#);
        let output = filter(&drop).xml.expect("有濾到東西");
        assert_eq!(paragraph_text(&output), "ac", "`false` 必須壓過段落祖先");
    }

    /// §2.2.1 第 3 點：`text:note` 等「不含字元資料」的元素**重設**段落祖先，
    /// 故其下的外來元素回到「丟棄內容」。
    #[test]
    fn adr0038_不含字元資料的元素重設段落祖先() {
        let xml = document("<text:p>a<text:note><loext:w>dropped</loext:w></text:note>b</text:p>");
        let output = filter(&xml).xml.expect("有濾到東西");
        assert!(!output.contains("dropped"), "{output}");
        // note 本身保留（它不是外來的），只是其中的外來元素連同內容消失；
        // note 前後的段落文字不受影響。
        assert_eq!(paragraph_text(&output), "a<text:note/>b");
    }

    /// §2.2.1 第 4 點：被丟棄的子樹內**不計數**。
    #[test]
    fn adr0038_丟棄的子樹內不計數() {
        let xml = document(
            r#"<loext:outer><loext:inner other:x="1" xmlns:other="urn:example:other"/></loext:outer>"#,
        );
        let filtered = filter(&xml);
        assert_eq!(filtered.counts.elements, 1, "只計最外層那一個");
        assert_eq!(filtered.counts.attributes, 0, "子樹內的外來屬性不計");
        assert_eq!(filtered.counts.namespaces.len(), 1);
    }

    /// §2.3.1：`math:`／`anim:` 是 ODF schema 自己定義的，**不**視為外來。
    /// 這正是與參考實作的已知分歧。
    #[test]
    fn adr0038_schema定義的math與anim不算外來() {
        assert!(is_odf_namespace("http://www.w3.org/1998/Math/MathML"));
        assert!(is_odf_namespace(
            "urn:oasis:names:tc:opendocument:xmlns:animation:1.0"
        ));
        assert!(is_odf_namespace(XML_NAMESPACE), "xml:id／xml:lang 必須保留");
        assert!(!is_odf_namespace(
            "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0"
        ));
        // RelaxNG 文法自身的命名空間（結構與 DTD 相容性註解）不是文件詞彙。
        assert!(!is_odf_namespace("http://relaxng.org/ns/structure/1.0"));
        assert!(!is_odf_namespace("http://relaxng.org/ns/compatibility/annotations/1.0"));
    }

    /// ADR-0038 §2.3：清單是**鎖定資產的函數**，不是人工維護的意見。
    ///
    /// 動態枚舉 lock 的 document schema，並與 runtime 清單做雙向比對。
    #[test]
    fn adr0038_命名空間清單與schema_lock各版本雙向相等() {
        // ADR-0090 §2.2：受理集合自 `OdfVersion::ALL` 導出，不再手寫。
        fn parse_version(value: &str) -> Option<OdfVersion> {
            OdfVersion::ALL
                .iter()
                .copied()
                .find(|version| version.as_str() == value)
        }
        // RelaxNG 文法自身的命名空間（結構＋DTD 相容性註解）不是 ODF 文件詞彙，
        // 以「類」排除 schema 端（ADR-0090 §2.2：ODF 1.1 的 schema 宣告了註解命名空間）。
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
            let version = parse_version(version_text)
                .unwrap_or_else(|| panic!("schema lock 出現未支援版本：{version_text}"));
            assert!(versions.insert(version), "document schema 版本重複");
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
                    "ODF {version_text} 的 schema 宣告了 `{prefix}` = {namespace}，\
                     但 ODF_NAMESPACES 沒有它——換 schema lock 時必須同步"
                );
                declared_by_any_version.insert(namespace.to_owned());
            }
        }
        assert!(
            !versions.is_empty(),
            "schema lock 必須至少有一份 document schema"
        );

        // `xml` 依 XML 規範恆綁定，不以 `xmlns:` 宣告出現，故只排除常數端的它；
        // 它仍須保留在 ODF_NAMESPACES，另由相鄰的行為測試明釘。
        let expected_from_schema: BTreeSet<String> = ODF_NAMESPACES
            .iter()
            .copied()
            .filter(|namespace| *namespace != XML_NAMESPACE)
            .map(str::to_owned)
            .collect();
        assert_eq!(
            declared_by_any_version, expected_from_schema,
            "ODF_NAMESPACES（排除恆綁定的 xml）必須恰為所有鎖定 document schema \
             宣告的文件詞彙命名空間聯集（排除 RelaxNG 文法自身）"
        );
    }
}
