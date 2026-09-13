//! ADR-0067 §2.9 的 walker：response schema 與凍結歸類表的雙向覆蓋檢查。
//!
//! 本模組整個是測試碼（`lib.rs` 以 `#[cfg(test)]` 掛入）。它承擔 §2.9 離開 DRAFT
//! 的機械條件：
//!
//! 1. **零遺漏**：schema 枚舉出的每一個鍵在歸類表恰有一列。
//!    反向變異「自歸類表刪除任一列」使其變紅——依據是 §2.9 逐字引錄的 `R5` §6.1
//!    （「任何未歸類 path 使測試變紅」）。
//! 2. **零孤兒**：歸類表的每一個 schema 來源列在枚舉中存在。
//!    反向變異「自 response schema 刪除任一 path」使其變紅——**這一個才是
//!    `R5` §6.3 的原文方向**（§6.3 逐字：「從 schema 刪除歸類表中任一列」）。
//! 3. **戳記一致**：表所記 `protocolSchemaSha256` 與 build 常數
//!    `ODF_RS_PROTOCOL_SCHEMA_SHA256` 相同。
//!
//! 另依裁決 `2026-08-23-fable-verdict-adr-0067-classification.md`：
//!
//! - `C-10`：**封閉前提由本 walker 自行斷言**，不沉默繼承任何不在現行 gate 集內的
//!   外部檢查。`verify-protocol` 曾連續 287 個 commit 為紅而無人察覺——一條紅了
//!   287 個 commit 的檢查不是前提的守衛。走過的每一個 object node 都斷言
//!   `additionalProperties` 恰為 `false`；出現本 walker 理解之外的 schema 組合子
//!   或指向本檔之外的 `$ref` 即變紅。
//! - `C-11`：非 `required` 的 property 其**存在與否**是結局相依的邊界可觀測量，
//!   branch 軸捕捉不到；walker 以 required 差集機械強制每一個此類 property
//!   有一列 `PRESENCE`。
//! - `C-12`：`errorResponse` 的 `result` **不得**特例化為單鍵。
//! - `C-9`：schema 外可觀測量以**字面清單**凍結於本測試源碼內；新增第四項必須
//!   改這裡，自清單刪除任一項使測試變紅。

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// 本 walker 理解的 schema 關鍵字。出現此集合之外者一律變紅（`C-10`）——
/// 沉默略過一個沒讀懂的組合子，就是一個比宣稱窄的檢查。
///
/// **本清單分兩類，界線是「會不會影響 path 枚舉」**：
/// `oneOf`／`anyOf`／`items`／`properties`／`$ref` 是**結構**關鍵字，本 walker 逐一
/// 處理；`minItems`／`maxItems`／`uniqueItems`／`minLength`／`pattern`／`minimum` 等是
/// **值域約束**，不增不減任何 path，故列為已知而不另處理。`C-10` 點名要擋的
/// （`patternProperties`／`unevaluatedProperties`／`allOf`／`if`／`$dynamicRef`）
/// 全部屬前者，不在本清單內。
///
/// `uniqueItems` 是**整份文件稽核上線後才第一次被看見**的：它在
/// `$defs.capabilities` 內已存在，而舊版 walker 走不到那裡（`adr-0067-rev4-review.md`
/// 的 `A1`）。它同時是 ledger `M5`「約束漂移對 path 鍵模型不可見」的一個實例——
/// 把它列為已知關鍵字**不會**使它的值域變更被察覺，那個缺口由 `M5` 承擔。
const KNOWN_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "$defs",
    "$ref",
    "type",
    "const",
    "enum",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minLength",
    "maxLength",
    "pattern",
    "minimum",
    "maximum",
    "oneOf",
    "anyOf",
    "format",
];

const RESULT_KINDS: &[&str] = &[
    "repairPlanResult",
    "repairCommitResult",
    "applyPlanResult",
    "applyCommitResult",
];

const ENVELOPE_KINDS: &[&str] = &["successResponse", "errorResponse"];

/// `C-17`：schema 外可觀測量的**通道 registry**，凍結於測試源碼。
///
/// 取代 `C-9` 的三項扁平枚舉。鍵是 `C-14` 的四條邊界通道——單發 process 的邊界通道
/// 恰四條，其封閉性由 process model 與 `spec/02` 的沙箱紀律承擔——每條通道恰有一種
/// 處置：分解成表列，或具名排除並附條文名。
///
/// **為什麼是 registry 而不是清單**：舊版 `C-9` 只檢查「表與清單彼此相符」，
/// **從不檢查任一份完整**，而兩份清單出自同一隻手。「六列」這個數字沒有東西背書。
/// 通道分解把缺口逼進一條**具名**通道裡：日後有人提出第十個觀測量，覆核可以問
/// 「它在哪條通道、該通道的分解為何漏了它」，而不是問一片無人認領的空地。
///
/// **完整性的上限，如實**：(i) 通道清單的完整性靠 `C-14` 的 process model 前提，
/// 不是機器檢查；(ii) 通道**內**分解的完整性是散文論證，由覆核逐通道抽驗，
/// 與 schema 側的機械完整性**不同級**。此即 §2.9 的**第四項殘差**。
struct BoundaryChannel {
    name: &'static str,
    rows: &'static [&'static str],
    exclusions: &'static [(&'static str, &'static str)],
}

const BOUNDARY_CHANNELS: &[BoundaryChannel] = &[
    BoundaryChannel {
        name: "exit-status",
        rows: &[".processExitCode==0", ".processExitCode!=0"],
        exclusions: &[],
    },
    BoundaryChannel {
        name: "stdout",
        // response schema 的值列與 PRESENCE 列另由零遺漏／零孤兒兩條承擔。
        rows: &[
            ".responseBytes.transportFrame",
            ".responseBytes.jsonEncoding",
            ".resourceResponseLimit.stdoutCapBehaviour",
            // `C-19` 修訂 `C-17`：stdout 由三項增為四項。registry 的鍵是**觀測
            // 通道**（觀測量於何處被讀出），不是成因——wall-clock 與取消旗標是
            // 成因；此選擇子的最細判別載體是 stdout envelope 的 `.error.code`
            // （exit 只剩類別 4，判別不了 deadline／cancel／response-limit 三者）。
            ".resourceOutcome.deadlineOrCancel",
        ],
        exclusions: &[],
    },
    BoundaryChannel {
        name: "stderr",
        rows: &[],
        exclusions: &[("stderr 全體", "C-14")],
    },
    BoundaryChannel {
        name: "filesystem",
        rows: &[
            ".artifactBytes.declaredRewrittenPartContent",
            ".artifactBytes.undeclaredEntryRawBytes",
            ".artifactBytes.containerEncoding",
            ".workspaceEffects.publishTransaction",
        ],
        exclusions: &[("artifact 檔案 metadata（mtime、permissions）", "C-16")],
    },
];

/// `C-24`：祖先 array 節點貢獻給其後代每一列的基數關鍵字。
///
/// 容器節點自己沒有列，所以不摺入的話，`.operations` 的 `maxItems` 一改，
/// 表上一列都不動——那正是 `constraint_drift_probe.py` 的第一個構造，
/// 也是「只取葉節點片段」這個天真設計會漏掉的地方。
const CARDINALITY: &[&str] = &["minItems", "maxItems", "uniqueItems"];

/// 決定性正規化，必須與 `enumerate_keys_r02.py` 的 `canonical()` 逐 byte 相同。
///
/// `serde_json::Value` 的 map 在未啟用 `preserve_order` 時即 `BTreeMap`，
/// 故 `to_string` 已是「鍵排序、無空白、非 ASCII 原樣 UTF-8」——與 Python 的
/// `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)` 對齊。
/// **這個對齊不是靠假設成立的**：兩側各自算出的指紋若不同，`C-24` 的比對測試
/// 立即變紅——那是本設計刻意要有的紅燈，不是巧合。
fn constraint_sha256(payload: &Value) -> String {
    Sha256::digest(payload.to_string().as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// `C-24`：value 列的所轄片段——解析後的 subschema 全樹，加上祖先 array 的基數。
fn value_fingerprint(node: &Value, ancestors: &[Value], ref_siblings: &[Value]) -> String {
    constraint_sha256(&serde_json::json!({
        "ancestorArrays": ancestors,
        "fragment": node,
        // `adr-0067-rev6-review.md` 的 `A1`：`$ref` 節點上的兄弟鍵與被引 schema 取
        // 合取，故依 `C-24` 的「`$ref` 全數解析後的 subschema 全樹」入片段。
        "refSiblings": ref_siblings,
    }))
}

/// `C-24`：`PRESENCE` 列的所轄片段——父 object 的 `required` 集合與該 property 名。
fn presence_fingerprint(parent: &Value, name: &str) -> String {
    let mut required: Vec<&str> = parent
        .get("required")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    required.sort_unstable();
    constraint_sha256(&serde_json::json!({
        "property": name,
        "required": required,
    }))
}

/// 歸屬枚舉恰三類，**無「未歸類」值**（§2.1）。
///
/// 面內成分與依性質出面的值是**閉集**，故以字面清單列出；具名管道是開放族，
/// 以 `channel:<非空名>` 收（歸類表宣告該族時寫的字面就是 `channel:<name>`）。
/// 清單獨立成 const，是因為歸類表的 `attributionValues` 欄位必須能與它機械對帳
/// ——首版它**只有一處寫入、零處讀取**，兩份清單可以各自演化而沒有任何紅燈
/// （`adr-0067-rev4-review.md` 的 `B9`）。
const CLOSED_ATTRIBUTIONS: &[&str] = &[
    "component:1",
    "component:2",
    "component:3",
    "component:4",
    "component:5",
    "outside:a",
    "outside:b",
    "outside:c",
    "outside:d",
    "outside:d-prime",
    "outside:d-double-prime",
];

/// 歸類表宣告開放管道族時所用的字面。
const CHANNEL_FAMILY_LITERAL: &str = "channel:<name>";

/// `C-31`：每一個獲授權的 `(clause, attribution)` **對**，與其現行列數。
///
/// `C-27` 原本凍結的是 `clause → attribution` 的**值集合**，而 rev6 的 `A4` 量到：
/// `clause` 與 `attribution` 在同一列上，一次編輯兩格，兩邊的集合都不變——246 of 253
/// 列可以這樣無聲重新歸類。`C-27` (iii) 自陳的邊界（「單值 clause 轄下必紅」）與實際
/// 邊界（「該列的 `(clause, attribution)` 對在表上唯一」）**不重合**，186 列中 184 列為假。
///
/// `C-31` 把比較基準升為**多重集**：每個授權對附其列數。任何**單列**重新歸類——改
/// `attribution`、改 `clause`、或兩格同改——必使恰兩個對的列數各異，或產生名冊外的對，
/// 故必紅。**這是算術保證的**，裁決方另於現行表窮舉 8,096 個「單列改為既有對」構形，
/// 實測 0 綠。
///
/// **名冊自此承載兩種性質，分立且如實**（`C-31` (ii)）：對的集合是**授權關係**，可逐項
/// 對照條文原文覆核；列數是**人口凍結**，不可對照條文覆核，只可對照歸類表的 diff。
/// 它不是 `C-1` 型的同步債——同步債在歧異時**靜默**，這裡歧異**即紅**；買到的是
/// 「每次列數變動必同批動名冊」的吵鬧（ADR-0034「保證吵鬧，不保證不可能」同則）。
///
/// **上限如實**：綠者恰為保持對多重集不變的兩欄編輯——**多列互償置換**（最小構形：
/// 兩列互換相異的對）與**名冊同批共改**仍綠，且機器**不驗**「該條文確實授權該列的
/// 歸屬」（rev6 `B4`）。守衛是凍結表的 diff 可見性、`C-18` (iii)／條件 4，與對名冊
/// diff 的逐項條文覆核。現況數字在 `reviews/LEDGER.md`，不在此。
const CLAUSE_ATTRIBUTIONS: &[(&str, &str, usize)] = &[
    ("ADR-0069 裁決 K-9", "channel:readContract:validate", 1),
    // ADR-0084 §2.5：`repairCommitResult .operations[].renamed[].{site,oldName,newName}`
    // 三列。條文 `AQ-2.3` 由 `2026-08-31-fable-verdict-adr-0084-redraft.md` 給定。
    ("AQ-2.3", "component:2", 3),
    ("C-11", "channel:provenance", 1),
    ("C-11", "component:1", 2),
    ("C-11", "outside:b", 5),
    ("C-12", "component:1", 1),
    ("C-12", "outside:b", 13),
    ("C-13", "channel:PROTOCOL_VERSION", 2),
    ("C-13", "channel:provenance", 6),
    ("C-13", "channel:toolIdentity", 4),
    ("C-16", "channel:PROTOCOL_VERSION", 2),
    ("C-16", "outside:d", 1),
    ("C-19", "outside:c", 1),
    ("C-2", "component:1", 8),
    ("C-2", "component:2", 4),
    ("C-2", "component:3", 4),
    ("C-2", "component:5", 2),
    ("C-3", "component:1", 78),
    ("C-4", "outside:b", 27),
    ("C-5", "outside:a", 25),
    ("C-6", "outside:d-double-prime", 6),
    ("C-7", "component:1", 2),
    ("C-8", "component:1", 2),
    ("C-8", "component:2", 2),
    ("C-8", "outside:a", 1),
    ("C-8", "outside:d", 1),
    ("§2.1 成分 3", "component:3", 4),
    ("§2.1 成分 4", "component:4", 4),
    ("§2.1 成分 5", "component:5", 3),
    ("§2.3 (a)", "component:1", 2),
    ("§2.3 (a)", "outside:a", 4),
    ("§2.3 (b)", "outside:b", 15),
    ("§2.3 (d′)", "outside:d-prime", 4),
    (
        "裁決 §9（settled 列逐列複核；出處為工單 §3）",
        "component:1",
        16,
    ),
];

/// `K-12`：歸類表內**實際出現**的具名管道名冊，凍結於測試源碼。
///
/// **這個洞是量測出來的**：把表中 `channel:readContract:validate` 改成
/// `channel:readContract:validte`（一個字母），62 根 walker 測試**全綠**——零孤兒
/// （path 仍在）、零遺漏（無鍵消失）、`C-24` 指紋（只蓋約束不蓋歸屬）、`KNOWN_CLAUSES`
/// （clause 欄未動）、歸屬值合法性（`channel:` 前綴非空即過）、戳記（schema bytes
/// 未動）——每一道既有 gate 都對它視而不見
/// （`2026-08-24-fable-verdict-adr-0069-k7-premises.md` 的 `K-12`）。
///
/// 這是 `C-22` 的**對偶**：`C-22` 關「宣告了值、沒有成員」，本條關「有了成員、
/// 沒人宣告過這個名」。族由 ADR 開放，時點成員由機器封閉。
///
/// **ADR 已具名而零表列的管道不入名冊**（`readContract:inspect`／
/// `readContract:project`／`registryVersion`／`SCHEMA_LOCK_REVISION`）——名冊若收
/// 「所有 ADR 具名過的管道」就變成與表脫鉤的第二權威清單，正是 `B9` 型的兩清單
/// 各自演化。收「表上實際出現的名」則每一項都有列背書。取得第一列之日入冊。
const KNOWN_CHANNELS: &[(&str, &str)] = &[
    ("PROTOCOL_VERSION", "C-13／C-16"),
    ("provenance", "C-13"),
    // 註必須是**條文名本身**，不是「條文名＋子項」——`K-9 (1)` 過不了 `B3` 新增的
    // 引註實在性檢查，而那正是它該做的事：註可被機械對回 `KNOWN_CLAUSES`。
    ("readContract:validate", "ADR-0069 裁決 K-9"),
    ("toolIdentity", "C-13"),
];

fn attribution_is_valid(value: &str) -> bool {
    CLOSED_ATTRIBUTIONS.contains(&value)
        || value
            .strip_prefix("channel:")
            .is_some_and(|name| !name.is_empty())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub kind: String,
    pub path: String,
    pub variant: String,
}

pub struct Walker<'a> {
    defs: &'a serde_json::Map<String, Value>,
}

impl<'a> Walker<'a> {
    pub fn new(document: &'a Value) -> Result<Self, String> {
        let defs = document
            .get("$defs")
            .and_then(Value::as_object)
            .ok_or_else(|| "response schema 沒有 $defs".to_owned())?;
        Ok(Self { defs })
    }

    /// `C-10`：每一個走過的 node 都自行斷言封閉與組合子可理解。
    fn audit(&self, node: &Value, where_: &str) -> Result<(), String> {
        let object = node
            .as_object()
            .ok_or_else(|| format!("{where_}：schema node 不是 object"))?;
        for key in object.keys() {
            if !KNOWN_KEYWORDS.contains(&key.as_str()) {
                return Err(format!("{where_}：未知的 schema 關鍵字 `{key}`"));
            }
        }
        if let Some(reference) = object.get("$ref").and_then(Value::as_str)
            && !reference.starts_with("#/$defs/")
        {
            return Err(format!("{where_}：指向本檔之外的 $ref `{reference}`"));
        }
        let is_object = object.get("type").and_then(Value::as_str) == Some("object")
            || object.contains_key("properties");
        if is_object && object.get("additionalProperties") != Some(&Value::Bool(false)) {
            return Err(format!(
                "{where_}：object 未關閉，additionalProperties = {:?}",
                object.get("additionalProperties")
            ));
        }
        Ok(())
    }

    fn branch_label(&self, branch: &Value) -> String {
        if let Some(reference) = branch.get("$ref").and_then(Value::as_str) {
            return reference.rsplit('/').next().unwrap_or(reference).to_owned();
        }
        let mut parts = Vec::new();
        let required: BTreeSet<&str> = branch
            .get("required")
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        for name in &required {
            let Some(property) = branch.get("properties").and_then(|p| p.get(*name)) else {
                continue;
            };
            if let Some(constant) = property.get("const") {
                parts.push(format!("{name}={constant}"));
            } else if let Some(values) = property.get("enum").and_then(Value::as_array) {
                let joined = values
                    .iter()
                    .map(|value| value.to_string())
                    .collect::<Vec<_>>()
                    .join("|");
                parts.push(format!("{name}={joined}"));
            }
        }
        if !parts.is_empty() {
            return parts.join(",");
        }
        if !required.is_empty() {
            return format!(
                "required=[{}]",
                required.iter().copied().collect::<Vec<_>>().join(",")
            );
        }
        format!(
            "<{}>",
            branch.get("type").and_then(Value::as_str).unwrap_or("?")
        )
    }

    /// 兄弟分支的標籤必須與分支一一對應；撞名會使兩個不同結局併成一鍵。
    fn branch_labels(&self, branches: &[Value], where_: &str) -> Result<Vec<String>, String> {
        let labels: Vec<String> = branches.iter().map(|b| self.branch_label(b)).collect();
        let unique: BTreeSet<&String> = labels.iter().collect();
        if unique.len() != labels.len() {
            return Err(format!("{where_}：分支標籤撞名 {labels:?}"));
        }
        Ok(labels)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk(
        &self,
        node: &Value,
        path: &str,
        variant: &[String],
        seen: &BTreeSet<String>,
        values: &mut Vec<(String, Vec<String>, String)>,
        presence: &mut Vec<(String, Vec<String>, String)>,
        ancestors: &[Value],
        ref_siblings: &[Value],
    ) -> Result<(), String> {
        let where_ = if path.is_empty() { "." } else { path };
        self.audit(node, where_)?;
        if let Some(reference) = node.get("$ref").and_then(Value::as_str) {
            let name = reference.rsplit('/').next().unwrap_or(reference).to_owned();
            if seen.contains(&name) {
                values.push((
                    format!("{path}[RECURSIVE]"),
                    variant.to_vec(),
                    value_fingerprint(node, ancestors, ref_siblings),
                ));
                return Ok(());
            }
            let mut seen = seen.clone();
            seen.insert(name.clone());
            let target = self
                .defs
                .get(&name)
                .ok_or_else(|| format!("{where_}：$defs 缺 `{name}`"))?;
            // `A1`：`$ref` 的兄弟鍵隨解析一起帶下去，否則它們不進任何列的片段。
            let mut carried = ref_siblings.to_vec();
            if let Some(map) = node.as_object() {
                let siblings: serde_json::Map<String, Value> = map
                    .iter()
                    .filter(|(key, _)| key.as_str() != "$ref")
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect();
                if !siblings.is_empty() {
                    carried.push(Value::Object(siblings));
                }
            }
            return self.walk(
                target, path, variant, &seen, values, presence, ancestors, &carried,
            );
        }
        for keyword in ["oneOf", "anyOf"] {
            if let Some(branches) = node.get(keyword).and_then(Value::as_array) {
                let labels = self.branch_labels(branches, where_)?;
                for (branch, label) in branches.iter().zip(labels) {
                    let mut next = variant.to_vec();
                    next.push(format!("{where_}={label}"));
                    self.walk(
                        branch,
                        path,
                        &next,
                        seen,
                        values,
                        presence,
                        ancestors,
                        ref_siblings,
                    )?;
                }
                return Ok(());
            }
        }
        if let Some(items) = node.get("items") {
            // `C-24`：容器節點無列，其基數關鍵字摺入後代各列的片段。
            let mut carried = ancestors.to_vec();
            let object = node.as_object().map(|map| {
                map.iter()
                    .filter(|(key, _)| CARDINALITY.contains(&key.as_str()))
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect::<serde_json::Map<String, Value>>()
            });
            carried.push(Value::Object(object.unwrap_or_default()));
            return self.walk(
                items,
                &format!("{path}[]"),
                variant,
                seen,
                values,
                presence,
                &carried,
                ref_siblings,
            );
        }
        if let Some(properties) = node.get("properties").and_then(Value::as_object) {
            let required: BTreeSet<&str> = node
                .get("required")
                .and_then(Value::as_array)
                .map(|list| list.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            for (name, child) in properties {
                let child_path = format!("{path}.{name}");
                if !required.contains(name.as_str()) {
                    // `C-11`：存在性本身是結局相依的邊界可觀測量。
                    presence.push((
                        child_path.clone(),
                        variant.to_vec(),
                        presence_fingerprint(node, name),
                    ));
                }
                self.walk(
                    child,
                    &child_path,
                    variant,
                    seen,
                    values,
                    presence,
                    ancestors,
                    ref_siblings,
                )?;
            }
            return Ok(());
        }
        values.push((
            path.to_owned(),
            variant.to_vec(),
            value_fingerprint(node, ancestors, ref_siblings),
        ));
        Ok(())
    }

    /// `C-10`：對**整份文件**斷言封閉前提與組合子可理解。
    ///
    /// **與 `keys()` 分開，是因為它們的域不同。** `keys()` 只走版本面所及之處，
    /// 而 `C-10` 的原文是「不限 result `$defs`——envelope 與全部內嵌 object
    /// 一體適用」。把封閉斷言掛在枚舉的遍歷上，斷言的域就縮成枚舉的域：
    /// 實測舊版只覆蓋 49 個 `$defs` 中的 **38** 個，`successResponse.result`
    /// 依 `C-12` 折疊為單鍵後，`inspectResult`／`projectResult`／`validateResult`
    /// 及其專屬子定義共 11 個從未被稽核——而 `$defs.capabilities` 內就有三個
    /// `uniqueItems`（本 walker 的未知關鍵字），舊版全綠。
    /// 由 `adr-0067-rev4-review.md` 的 `A1` 查出。
    pub fn audit_document(&self, document: &Value) -> Result<usize, String> {
        fn visit(
            walker: &Walker<'_>,
            node: &Value,
            where_: &str,
            audited: &mut usize,
        ) -> Result<(), String> {
            match node {
                Value::Object(map) => {
                    if map.contains_key("type")
                        || map.contains_key("properties")
                        || map.contains_key("$ref")
                        || map.contains_key("oneOf")
                        || map.contains_key("anyOf")
                        || map.contains_key("items")
                        || map.contains_key("enum")
                        || map.contains_key("const")
                    {
                        walker.audit(node, where_)?;
                        *audited += 1;
                    }
                    for (key, value) in map {
                        if key == "properties" || key == "$defs" {
                            let Some(children) = value.as_object() else {
                                return Err(format!("{where_}.{key} 不是 object"));
                            };
                            for (name, child) in children {
                                visit(walker, child, &format!("{where_}.{name}"), audited)?;
                            }
                        } else if matches!(key.as_str(), "oneOf" | "anyOf" | "items") {
                            visit(walker, value, &format!("{where_}.{key}"), audited)?;
                        }
                    }
                    Ok(())
                }
                Value::Array(items) => {
                    for (index, item) in items.iter().enumerate() {
                        visit(walker, item, &format!("{where_}[{index}]"), audited)?;
                    }
                    Ok(())
                }
                _ => Ok(()),
            }
        }
        let mut audited = 0;
        visit(self, document, "#", &mut audited)?;
        Ok(audited)
    }

    /// `C-24`：把一棵 subschema 的 `$ref` **全數解析**，供片段指紋使用。
    ///
    /// `C-24` 的片段定義原文是「該鍵於其 variant 分支內、**`$ref` 全數解析後**的
    /// subschema 全樹」。`walk()` 在每一個下降點都解析 `$ref`，唯獨 `C-12` 的
    /// `successResponse.result` 折疊列直接把**未解析**的
    /// `{"oneOf":[{"$ref": …}, …]}` 交給指紋函式，於是 `inspectResult`／
    /// `projectResult` 及其私有子定義**不進入任何一列的片段**——schema 內唯一的
    /// `description`（ADR-0069 `K-4` 的語意載體，`C-24` 明文點名該入片段）因此可被
    /// 反轉而 63 根全綠（`adr-0067-rev5-review.md` 的 `A1`，含對照組）。
    ///
    /// 環狀 `$ref` 以路徑上的 `seen` 集合止住，並在原處留下 `$refUnresolved` 標記
    /// ——**不是靜默丟棄**：一個被丟掉的環在指紋上與不存在無法區分。
    fn resolve_refs(&self, node: &Value, seen: &BTreeSet<String>) -> Result<Value, String> {
        match node {
            Value::Object(map) => {
                if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
                    let name = reference.rsplit('/').next().unwrap_or(reference).to_owned();
                    // `$ref` 的**兄弟鍵**：JSON Schema 2020-12 下它們與被引 schema
                    // 取合取，故「`$ref` 全數解析後的 subschema 全樹」依條文包含它們。
                    // 舊版在看到 `$ref` 的瞬間離開該節點，兄弟鍵一個都不進片段——
                    // 於是一個**面內 `component:1`** 欄位的值域可以被收緊而 17/17 全綠
                    // （`adr-0067-rev6-review.md` 的 `A1`，含三組對照）。
                    let siblings: serde_json::Map<String, Value> = map
                        .iter()
                        .filter(|(key, _)| key.as_str() != "$ref")
                        .map(|(key, value)| (key.clone(), value.clone()))
                        .collect();
                    if seen.contains(&name) {
                        return Ok(serde_json::json!({
                            "$refUnresolved": name,
                            "$refSiblings": siblings,
                        }));
                    }
                    let target = self
                        .defs
                        .get(&name)
                        .ok_or_else(|| format!("$defs 缺 `{name}`（解析片段時）"))?;
                    let mut next = seen.clone();
                    next.insert(name);
                    let resolved = self.resolve_refs(target, &next)?;
                    if siblings.is_empty() {
                        return Ok(resolved);
                    }
                    // 合取以具名形式表示，不假裝實作 JSON Schema 的合併語意——
                    // 本欄要的是**可見性**：兄弟鍵動了，指紋就動。
                    let mut resolved_siblings = serde_json::Map::new();
                    for (key, value) in &siblings {
                        resolved_siblings.insert(key.clone(), self.resolve_refs(value, seen)?);
                    }
                    return Ok(serde_json::json!({
                        "$refResolved": resolved,
                        "$refSiblings": Value::Object(resolved_siblings),
                    }));
                }
                let mut out = serde_json::Map::new();
                for (key, value) in map {
                    out.insert(key.clone(), self.resolve_refs(value, seen)?);
                }
                Ok(Value::Object(out))
            }
            Value::Array(items) => Ok(Value::Array(
                items
                    .iter()
                    .map(|item| self.resolve_refs(item, seen))
                    .collect::<Result<Vec<_>, _>>()?,
            )),
            other => Ok(other.clone()),
        }
    }

    /// 枚舉全部 `(kind, path, variant)` 鍵，含 `PRESENCE` 列。
    pub fn keys(&self) -> Result<BTreeSet<Key>, String> {
        Ok(self.keys_with_constraints()?.into_keys().collect())
    }

    /// 同 `keys()`，另附每列的 `C-24` 約束指紋。
    ///
    /// **兩者共用同一次走訪，是刻意的**：指紋若由第二次獨立走訪算出，兩次走訪
    /// 對「哪個節點是這一列的所轄片段」可以有不同答案，而沒有任何東西會發現。
    /// `schemaExternal` 列不在此——其所指不在 response schema 內（`C-24`）。
    pub fn keys_with_constraints(&self) -> Result<BTreeMap<Key, String>, String> {
        let mut keys: BTreeMap<Key, String> = BTreeMap::new();
        let mut push = |kind: &str, path: String, variant: String, constraint: String| {
            let key = Key {
                kind: kind.to_owned(),
                path,
                variant,
            };
            if keys.insert(key.clone(), constraint).is_some() {
                return Err(format!("兩條不同的走訪路徑產生同一鍵：{key:?}"));
            }
            Ok(())
        };
        let render = |variant: &[String]| -> String {
            if variant.is_empty() {
                "*".to_owned()
            } else {
                variant.join(" & ")
            }
        };
        let render_presence = |variant: &[String]| -> String {
            if variant.is_empty() {
                "PRESENCE".to_owned()
            } else {
                format!("PRESENCE & {}", variant.join(" & "))
            }
        };
        for kind in RESULT_KINDS {
            let (mut values, mut presence) = (Vec::new(), Vec::new());
            let reference = serde_json::json!({ "$ref": format!("#/$defs/{kind}") });
            self.walk(
                &reference,
                "",
                &[],
                &BTreeSet::new(),
                &mut values,
                &mut presence,
                &[],
                &[],
            )?;
            for (path, variant, constraint) in values {
                push(kind, path, render(&variant), constraint)?;
            }
            for (path, variant, constraint) in presence {
                push(kind, path, render_presence(&variant), constraint)?;
            }
        }
        for kind in ENVELOPE_KINDS {
            let node = self
                .defs
                .get(*kind)
                .ok_or_else(|| format!("$defs 缺 `{kind}`"))?;
            self.audit(node, kind)?;
            let properties = node
                .get("properties")
                .and_then(Value::as_object)
                .ok_or_else(|| format!("{kind} 沒有 properties"))?;
            let required: BTreeSet<&str> = node
                .get("required")
                .and_then(Value::as_array)
                .map(|list| list.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            for (name, child) in properties {
                let path = format!(".{name}");
                if !required.contains(name.as_str()) {
                    push(
                        kind,
                        path.clone(),
                        "PRESENCE".to_owned(),
                        presence_fingerprint(node, name),
                    )?;
                }
                // `C-12`：只有 success 側的 `result` 得折疊為單鍵。
                if name == "result" && *kind == "successResponse" {
                    // `C-24` 的片段是**解析後**的全樹。折疊列此前傳未解析的節點，
                    // 使折疊區內的約束與註解漂移對本欄不可見（`A1`）。
                    //
                    // `C-34` 課的鏡射登錄（逐字；rev8 `A3` 指出本半完全未做）：
                    //
                    // 「折疊列 `successResponse .result` 之指紋涵蓋全部 result kind
                    // 之解析樹，含 §3.4 置於版本面外之 `inspectResult`／
                    // `projectResult`／`validateResult`——該列之紅是**可見性訊號**
                    // （解析樹內有東西動了），不是面內判定；所動之處屬不屬版本面，
                    // 依 §3.4 與 §2.3 判，不依該列之歸屬欄。多紅是刻意的安全方向
                    // （`C-24`）；縮小折疊解析範圍即重開 rev5 `A1` 之洞（`K-4` 之
                    // `description` 在該樹內），非經 ADR 不得為之。」
                    let mut seen = BTreeSet::new();
                    seen.insert((*kind).to_owned());
                    let resolved = self.resolve_refs(child, &seen)?;
                    push(
                        kind,
                        ".result".to_owned(),
                        "*".to_owned(),
                        value_fingerprint(&resolved, &[], &[]),
                    )?;
                    continue;
                }
                let (mut values, mut presence) = (Vec::new(), Vec::new());
                let mut seen = BTreeSet::new();
                seen.insert((*kind).to_owned());
                self.walk(
                    child,
                    &path,
                    &[],
                    &seen,
                    &mut values,
                    &mut presence,
                    &[],
                    &[],
                )?;
                for (p, variant, constraint) in values {
                    push(kind, p, render(&variant), constraint)?;
                }
                for (p, variant, constraint) in presence {
                    push(kind, p, render_presence(&variant), constraint)?;
                }
            }
        }
        Ok(keys)
    }
}

fn repository_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap_or_else(|error| {
        panic!("讀不到 {}：{error}", path.display());
    }))
    .unwrap_or_else(|error| panic!("{} 不是合法 JSON：{error}", path.display()))
}

/// 表的**全部**列——呼叫端各自決定要不要濾掉 `schemaExternal`（`adr-0067-rev7-review.md` 的 `B6`：舊註描述了一個不存在的過濾），鍵與其歸屬。
fn table_rows(table: &Value) -> BTreeMap<Key, (String, String)> {
    table["rows"]
        .as_array()
        .expect("歸類表的 rows 不是陣列")
        .iter()
        .map(|row| {
            (
                Key {
                    kind: row["kind"].as_str().expect("kind").to_owned(),
                    path: row["path"].as_str().expect("path").to_owned(),
                    variant: row["variant"].as_str().expect("variant").to_owned(),
                },
                (
                    row["attribution"].as_str().expect("attribution").to_owned(),
                    row["clause"].as_str().expect("clause").to_owned(),
                ),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table_and_keys() -> (Value, BTreeSet<Key>) {
        let root = repository_root();
        let schema = read_json(&root.join("schemas/protocol/v1/response.schema.json"));
        let table = read_json(&root.join("schemas/protocol/v1/surface-classification.json"));
        let walker = Walker::new(&schema).expect("建立 walker");
        let keys = walker.keys().expect("枚舉鍵");
        (table, keys)
    }

    /// **零遺漏**（§2.9 條件 2 方向 (i)，依據 `R5` §6.1）。
    ///
    /// 反向變異：自歸類表刪除任一列 ⇒ 本條變紅。
    #[test]
    fn adr0067_歸類表對response_schema零遺漏() {
        let (table, keys) = table_and_keys();
        let rows = table_rows(&table);
        let missing: Vec<&Key> = keys.iter().filter(|key| !rows.contains_key(key)).collect();
        assert!(
            missing.is_empty(),
            "{} 個邊界可觀測量未入歸類表（§2.1：歸屬枚舉無「未歸類」值）：{:#?}",
            missing.len(),
            &missing[..missing.len().min(12)]
        );
    }

    /// **零孤兒**（§2.9 條件 2 方向 (ii)——`R5` §6.3 的原文方向）。
    ///
    /// 反向變異：自 response schema 刪除任一 path ⇒ 該列成為孤兒 ⇒ 本條變紅。
    #[test]
    fn adr0067_歸類表無孤兒列() {
        let (table, keys) = table_and_keys();
        let rows = table_rows(&table);
        let orphans: Vec<&Key> = rows
            .keys()
            .filter(|key| key.kind != "schemaExternal" && !keys.contains(*key))
            .collect();
        assert!(
            orphans.is_empty(),
            "{} 列在 response schema 已無對應 path：{:#?}",
            orphans.len(),
            &orphans[..orphans.len().min(12)]
        );
    }

    /// **戳記一致**（§2.9 條件 3，`R5` §6.3 逐字回復的 bundle 雜湊要求）。
    #[test]
    fn adr0067_歸類表的bundle雜湊與build常數一致() {
        let (table, _) = table_and_keys();
        assert_eq!(
            table["protocolSchemaSha256"].as_str().expect("欄位缺"),
            env!("ODF_RS_PROTOCOL_SCHEMA_SHA256"),
            "歸類表所記 bundle 雜湊與 build 常數不符"
        );
    }

    /// 每個鍵**恰**有一種歸屬（§2.1），且 `clause` 欄指向真實條文。
    ///
    /// `adr-0067-rev4-review.md` 的 `A2`：舊版對表本身零約束——重複列帶互相衝突的
    /// 歸屬、`clause` 欄寫一個不存在的條文名，七根測試全綠。§2.1 的「**恰**有一種
    /// 歸屬」原本沒有任何機器守衛。
    #[test]
    fn adr0067_歸類表每鍵恰一歸屬且條文名為實() {
        let (table, _) = table_and_keys();
        let rows = table["rows"].as_array().expect("rows");
        let mut seen: BTreeMap<Key, BTreeSet<String>> = BTreeMap::new();
        for row in rows {
            let key = Key {
                kind: row["kind"].as_str().expect("kind").to_owned(),
                path: row["path"].as_str().expect("path").to_owned(),
                variant: row["variant"].as_str().expect("variant").to_owned(),
            };
            seen.entry(key)
                .or_default()
                .insert(row["attribution"].as_str().expect("attribution").to_owned());
        }
        assert_eq!(
            seen.len(),
            rows.len(),
            "歸類表有重複鍵——§2.1 要求每個邊界可觀測量**恰**有一種歸屬"
        );
        let conflicting: Vec<_> = seen
            .iter()
            .filter(|(_, values)| values.len() > 1)
            .map(|(key, values)| (key.path.clone(), values.clone()))
            .collect();
        assert!(conflicting.is_empty(), "同一鍵有多個歸屬：{conflicting:#?}");

        // `clause` 必須指向本 ADR 或其裁決真實存在的條文，不得是自由字串。
        let unknown: Vec<String> = rows
            .iter()
            .map(|row| row["clause"].as_str().expect("clause").to_owned())
            .filter(|clause| {
                // **前綴逃逸已關閉**（`adr-0067-rev5-review.md` 的 `B1`）：舊版接受
                // `§2.1 成分 <任意>` 與 `§2.3 (<任意>`，於是 19 列可以指向不存在的
                // 條文而 63 根全綠。成分只有 1–5、出面只有 (a)–(d″)，兩者都是**閉集**，
                // 白名單化的成本近乎零——而本測試的 doc comment 宣稱的正是
                // 「不得是自由字串」。
                !KNOWN_CLAUSES.contains(&clause.as_str())
                    && !COMPONENT_CLAUSES.contains(&clause.as_str())
                    && !OUT_OF_SURFACE_CLAUSES.contains(&clause.as_str())
            })
            .collect();
        assert!(
            unknown.is_empty(),
            "clause 欄指向不存在的條文：{unknown:#?}"
        );
    }

    /// 歸屬值恰三類，**無「未歸類」**（§2.1）。
    #[test]
    fn adr0067_歸類表的歸屬值全部合法() {
        let (table, _) = table_and_keys();
        let bad: Vec<(String, String)> = table_rows(&table)
            .iter()
            .filter(|(_, (attribution, _))| !attribution_is_valid(attribution))
            .map(|(key, (attribution, _))| (key.path.clone(), attribution.clone()))
            .collect();
        assert!(bad.is_empty(), "非法歸屬值：{bad:#?}");
    }

    /// `C-9`：schema 外可觀測量以字面清單凍結於**本測試源碼**內。
    ///
    /// 兩個方向都紅：表少一項（新增第四項卻沒改這裡）與表多一項
    /// （改了這裡卻沒改表）。
    #[test]
    fn adr0067_schema外可觀測量與源碼字面清單雙向相等() {
        let (table, _) = table_and_keys();
        let listed: BTreeSet<String> = table_rows(&table)
            .keys()
            .filter(|key| key.kind == "schemaExternal")
            .map(|key| key.path.clone())
            .collect();
        let frozen: BTreeSet<String> = BOUNDARY_CHANNELS
            .iter()
            .flat_map(|channel| channel.rows.iter().map(|row| (*row).to_owned()))
            .collect();
        assert_eq!(
            listed, frozen,
            "schema 外可觀測量的表列與通道 registry 不符——雙向；新增一列必須改測試源碼"
        );
    }

    /// `C-17`：通道 registry 自身的形狀——恰四條通道，每條恰有一種處置。
    ///
    /// 這一條與上面的雙向相等**不同**：那條驗表與 registry 一致，這條驗 registry
    /// 本身沒有塌陷成一份無人背書的清單。
    #[test]
    fn adr0067_邊界通道registry恰四條且每條有處置() {
        const EXPECTED_CHANNELS: [&str; 4] = ["exit-status", "filesystem", "stderr", "stdout"];
        let names: BTreeSet<&str> = BOUNDARY_CHANNELS.iter().map(|c| c.name).collect();
        assert_eq!(
            names,
            BTreeSet::from(EXPECTED_CHANNELS),
            "通道 registry 的鍵不是 `C-14` 的四條——新增通道是協定變更控制事件"
        );
        for channel in BOUNDARY_CHANNELS {
            assert!(
                !channel.rows.is_empty() || !channel.exclusions.is_empty(),
                "通道 `{}` 既無表列也無具名排除——`C-17` 要求每條通道恰有一種處置",
                channel.name
            );
            for (subject, clause) in channel.exclusions {
                assert!(
                    clause.starts_with("C-"),
                    "通道 `{}` 的排除項 `{subject}` 未附條文名",
                    channel.name
                );
            }
        }
    }

    /// 歸類表宣告的 `attributionValues` 與 walker 的合法值清單**雙向相等**。
    ///
    /// `adr-0067-rev4-review.md` 的 `B9`：該欄位首版**只有一處寫入**（產生器）、
    /// **零處讀取**，於是它與 `attribution_is_valid()` 可以各自演化而全綠。
    /// 這與 `C-9` 對 schema 外清單所立的雙向相等是同一個機制，只是那時漏了這一份。
    /// 本條驗的是**兩份清單相等**，不驗任一份完整——完整性由 §2.1 的條文與覆核承擔，
    /// 與 `C-17` 對通道 registry 的同一句話同級，不得混為一談。
    #[test]
    fn adr0067_歸類表宣告的歸屬值與walker白名單雙向相等() {
        let (table, _) = table_and_keys();
        let declared: Vec<String> = table["attributionValues"]
            .as_array()
            .expect("attributionValues")
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .expect("attributionValues 項不是字串")
                    .to_owned()
            })
            .collect();
        let mut expected: Vec<String> = CLOSED_ATTRIBUTIONS
            .iter()
            .map(|value| (*value).to_owned())
            .collect();
        expected.sort();
        expected.push(CHANNEL_FAMILY_LITERAL.to_owned());
        assert_eq!(
            declared, expected,
            "歸類表的 attributionValues 與 walker 的合法值清單不符——雙向；\
             兩份清單任一方變動都必須改另一方"
        );
        // 宣告的每一個值都必須真的通過 walker 的判定（開放族的字面除外，
        // 它是族的宣告而不是一個歸屬值）。
        for value in &declared {
            if value == CHANNEL_FAMILY_LITERAL {
                continue;
            }
            assert!(
                attribution_is_valid(value),
                "歸類表宣告了 walker 不接受的歸屬值：{value}"
            );
        }
    }

    /// `C-24`：每一 value／`PRESENCE` 列的 `constraintSha256` 與 walker 重算相符。
    ///
    /// 這一條補的是 **path 鍵模型的值域軸盲區**（ledger 的 `M5`）：陣列基數、
    /// enum 值域、`const` 值的變更**不增不減任何 path**，於是零遺漏與零孤兒兩向
    /// 都維持全綠，唯一會紅的 bundle 戳記又能被機械重蓋清掉——重蓋過程一格都
    /// 不必讀。逐列指紋使同一個變更在 diff 上以**受影響的列**現形。
    ///
    /// **本條強制的是可見性，不是理解。** 指紋可以被工具一次全部重算；擋住的是
    /// 「沒有任何一列動過」這件事，理解義務由 `C-18` (iii) 與條件 4 承擔。
    /// 這與 `C-17` 第四殘差同級，如實登錄，不宣稱歸零（`C-24`）。
    ///
    /// 附帶：本條同時是 Rust walker 與 `enumerate_keys_r02.py` 的**跨語言對帳**。
    /// 兩側各自算指紋，正規化只要有一個 byte 不同，這裡立刻紅。
    #[test]
    fn adr0067_每列的約束指紋與walker重算相符() {
        let (table, _) = table_and_keys();
        let root = repository_root();
        let schema = read_json(&root.join("schemas/protocol/v1/response.schema.json"));
        let walker = Walker::new(&schema).expect("建立 walker");
        let computed = walker.keys_with_constraints().expect("枚舉鍵與指紋");

        let mut mismatched = Vec::new();
        let mut missing_field = Vec::new();
        let mut unexpected_field = Vec::new();
        for row in table["rows"].as_array().expect("rows") {
            let kind = row["kind"].as_str().expect("kind");
            let declared = row.get("constraintSha256").and_then(Value::as_str);
            if kind == "schemaExternal" {
                // `C-24`：schema 外列免設此欄——其所指不在 response schema 內。
                if declared.is_some() {
                    unexpected_field.push(row["path"].as_str().unwrap_or("?").to_owned());
                }
                continue;
            }
            let key = Key {
                kind: kind.to_owned(),
                path: row["path"].as_str().expect("path").to_owned(),
                variant: row["variant"].as_str().expect("variant").to_owned(),
            };
            let Some(declared) = declared else {
                missing_field.push(format!("{} {}", key.kind, key.path));
                continue;
            };
            let expected = computed
                .get(&key)
                .expect("零孤兒測試保證此鍵存在於 schema 側");
            if declared != expected {
                mismatched.push(format!(
                    "{} {} [{}]：表 {declared} ≠ 重算 {expected}",
                    key.kind, key.path, key.variant
                ));
            }
        }
        assert!(
            missing_field.is_empty(),
            "以下列缺 constraintSha256（`C-24` 要求每一 value／PRESENCE 列皆有）：{missing_field:#?}"
        );
        assert!(
            unexpected_field.is_empty(),
            "schemaExternal 列不得有 constraintSha256（`C-24`）：{unexpected_field:#?}"
        );
        assert!(
            mismatched.is_empty(),
            "以下列的約束指紋與重算不符——約束漂移了而 path 集合沒動：{mismatched:#?}"
        );
    }

    /// 凍結資產**實際用到**的每一個 schema 關鍵字，三份白名單都必須認得。
    ///
    /// 同一批凍結資產上有**三份互相獨立的關鍵字白名單**：本檔的 `KNOWN_KEYWORDS`、
    /// `odf_rs_lab/schema.py` 的 `_SUPPORTED ∪ _ANNOTATIONS`、以及探針枚舉器的
    /// `KNOWN_KEYWORDS`。它們可以各自演化到某一份漏掉一個關鍵字，而只有在**有人
    /// 真的用到那個關鍵字的那一天**才會爆——ADR-0069 `K-4` 的 `description` 就是
    /// 那一天：裁決寫「walker 的 `KNOWN_KEYWORDS` 已含 `description`（本方查證）」，
    /// 該句對 Rust 為真、對 Python 為假，剛修好的 `verify-protocol` 當場轉紅。
    ///
    /// 該事件的處置是把 `description` 加進 Python 那份——**移除具名實例**。
    /// 首輪查核指出該類仍有兩個活著的實例（`anyOf`、`format`，Rust 有而 Python
    /// 沒有），只是今天沒有資產用到（`adr-0069-rev1-review.md` 的 `B1`）。
    ///
    /// **本測試刻畫的性質，如實**：「凡資產用到、**且至少一份認得**的關鍵字，三份都
    /// 認得」。實作先取三份的**聯集**再與資產用到的關鍵字取交集，所以**三份都不認得**
    /// 的關鍵字根本不進入受檢集合——`adr-0067-rev5-review.md` 的 `B7` 以
    /// `request.schema.json` 根層加 `"examples"` ＋機械重蓋兩個戳記實測，62 根全綠。
    /// 該殘差由**另一道閘門**承接：`verify-protocol` 的 `StrictSchema` 對同一構造回
    /// 「unsupported schema keyword examples」（查核方實測）。分工如實登錄，不合併宣稱。
    ///
    /// 不是「三份逐字相等」：
    /// 後者會把「某份多列一個沒人用的關鍵字」也判成錯，那不是缺陷。上限如實登錄
    /// ——它不保證未使用的關鍵字在三份間一致，只保證**啟用一個新關鍵字必然先
    /// 讓這裡變紅**，而那正是 `description` 那天缺的紅燈。
    #[test]
    fn 凍結資產用到的關鍵字三份白名單都認得() {
        let root = repository_root();
        // 資產實際用到的關鍵字：兩份 protocol schema 內每一個 object 的鍵。
        fn collect(node: &Value, used: &mut BTreeSet<String>) {
            match node {
                Value::Object(map) => {
                    for (key, value) in map {
                        // `properties`／`$defs` 之下是**名字**不是關鍵字。
                        if key == "properties" || key == "$defs" {
                            used.insert(key.clone());
                            if let Some(children) = value.as_object() {
                                for child in children.values() {
                                    collect(child, used);
                                }
                            }
                            continue;
                        }
                        used.insert(key.clone());
                        collect(value, used);
                    }
                }
                Value::Array(items) => items.iter().for_each(|item| collect(item, used)),
                _ => {}
            }
        }
        let mut used = BTreeSet::new();
        for asset in [
            "schemas/protocol/v1/request.schema.json",
            "schemas/protocol/v1/response.schema.json",
        ] {
            collect(&read_json(&root.join(asset)), &mut used);
        }
        // enum／const 的**值**不是關鍵字；只有 object 的鍵才是，而值裡的 object
        // （例如 `const` 指向一個物件）目前不存在。以 Rust 白名單為過濾器會使本
        // 測試恆真，故改以「出現在任一份白名單內」為關鍵字的判準——三份的聯集。
        let rust: BTreeSet<String> = KNOWN_KEYWORDS.iter().map(|k| (*k).to_owned()).collect();
        let python = python_keyword_set(
            &root.join("odf_rs_lab/schema.py"),
            &["_ANNOTATIONS", "_SUPPORTED"],
        );
        let probe = python_keyword_set(
            &root.join("tests/host/support/enumerate_keys_r02.py"),
            &["KNOWN_KEYWORDS"],
        );
        assert!(
            python.len() > 10 && probe.len() > 10,
            "白名單解析失敗，不是通過"
        );
        let union: BTreeSet<String> = rust
            .union(&python)
            .chain(probe.iter())
            .cloned()
            .collect::<BTreeSet<_>>();
        let used: BTreeSet<String> = used.intersection(&union).cloned().collect();
        for (name, list) in [
            ("Rust walker", &rust),
            ("StrictSchema", &python),
            ("枚舉器", &probe),
        ] {
            let missing: Vec<&String> = used.difference(list).collect();
            assert!(
                missing.is_empty(),
                "{name} 的白名單缺凍結資產實際用到的關鍵字：{missing:?}"
            );
        }
    }

    /// 自 Python 源碼取出一或多個字面 set／frozenset 的字串成員。
    fn python_keyword_set(path: &Path, names: &[&str]) -> BTreeSet<String> {
        let source = fs::read_to_string(path).expect("讀 Python 檔");
        let mut out = BTreeSet::new();
        for name in names {
            let Some(start) = source.find(&format!("{name} = {{")) else {
                panic!("{}：找不到 {name}", path.display());
            };
            let body = &source[start..];
            let end = body.find('}').expect("未閉合的 set 字面");
            for token in body[..end].split('"').skip(1).step_by(2) {
                out.insert(token.to_owned());
            }
        }
        out
    }

    const KNOWN_CLAUSES: [&str; 18] = [
        "C-1",
        "C-2",
        "C-3",
        "C-4",
        "C-5",
        "C-6",
        "C-7",
        "C-8",
        "C-11",
        "C-12",
        "C-13",
        // `C-16`／`C-17` 由 `2026-08-23-fable-verdict-adr-0067-schema-external.md`
        // 給定。加進本清單是被機器逼出來的：三個新列落地時本測試先紅。
        "C-16",
        "C-17",
        // ADR-0069 `K-9`：`errorResponse.result.readContractVersion` 的歸屬。
        // 同樣是被逼出來的——該裁決自己的 `K-8` 說不會新增列，walker 的
        // 零遺漏方向證明會，`K-9` 是其更正。
        "ADR-0069 裁決 K-9",
        "§2.1 成分 3",
        // `裁決 §9`：分類裁決對工單 §3 的 88 個 settled 列逐列複核的那一節。
        // 首版把這 16 列的 `clause` 寫成「工單 §3（裁決 §9 …）」，權威順序寫反
        // ——裁決 §9 正是在指出工單 §3 有四處問題（`adr-0067-rev4-review.md`
        // 的 `B11`）。工單保留在括號內作出處。
        "裁決 §9（settled 列逐列複核；出處為工單 §3）",
        // `C-19`：§2.3 (c) 的選擇子列。加進本清單同樣是被機器逼出來的——
        // 該列落地時本測試先紅，與 `C-16` 三列落地時是同一機制。
        "C-19",
        // `AQ-2.3`：ADR-0084 的三列改名對。同樣是被機器逼出來的——三列落地時
        // 本測試先紅（「clause 欄指向不存在的條文」逐字點名三次）。
        // **本清單不在 ADR-0084 起草時所引探針的封閉集合內**：該探針為關閉計數
        // 沿用既有條文 `§2.1 成分 5`（已在 `COMPONENT_CLAUSES` 內），故從未觸及
        // 本清單。真正的封閉集合因新條文而多出這一項。
        "AQ-2.3",
    ];

    /// `C-31`：`(clause, attribution)` 對的**列數多重集**與源碼名冊相等。
    ///
    /// 集合對集合的比較看不見「同列兩格一起改」——`C-27` 原本如此，rev6 的 `A4` 量到
    /// 246 of 253 列可以那樣無聲漂移。多重集把每個對的**列數**也釘住，於是任何單列的
    /// 重新歸類必使恰兩個對的列數各異（或產生名冊外的對），算術上必紅。
    ///
    /// **失敗訊息必須列名列數相異的對**——`C-31` (i) 明文「僅布林紅不列名者不合本條」。
    ///
    /// 綠者恰為保持多重集不變的編輯：多列互償置換與名冊同批共改。那是登錄的餘量，
    /// 不是缺陷洩漏，其守衛在 `C-18` (iii)／條件 4 與對名冊 diff 的逐項覆核。
    #[test]
    fn adr0067_條文與歸屬的對應與源碼名冊多重集相等() {
        let (table, _) = table_and_keys();
        let mut in_table: BTreeMap<(String, String), usize> = BTreeMap::new();
        for row in table["rows"].as_array().expect("rows") {
            *in_table
                .entry((
                    row["clause"].as_str().expect("clause").to_owned(),
                    row["attribution"].as_str().expect("attribution").to_owned(),
                ))
                .or_default() += 1;
        }
        let roster: BTreeMap<(String, String), usize> = CLAUSE_ATTRIBUTIONS
            .iter()
            .map(|(clause, attribution, count)| {
                (((*clause).to_owned(), (*attribution).to_owned()), *count)
            })
            .collect();

        let mut differing = Vec::new();
        for key in in_table
            .keys()
            .chain(roster.keys())
            .collect::<BTreeSet<_>>()
        {
            let actual = in_table.get(key).copied().unwrap_or(0);
            let expected = roster.get(key).copied().unwrap_or(0);
            if actual != expected {
                differing.push(format!(
                    "({}, {})：表 {actual} 列 ≠ 名冊 {expected} 列",
                    key.0, key.1
                ));
            }
        }
        assert!(
            differing.is_empty(),
            "(clause, attribution) 對的列數與 CLAUSE_ATTRIBUTIONS 不符——\
             任何單列重新歸類必在此現形（`C-31`）：{differing:#?}"
        );
    }

    /// `C-32`：容器節點自身可帶的鍵，逐類白名單＋釘定，fail-closed。
    ///
    /// `C-25` 禁絕了容器上的 `description`／`title`，而 rev7 的 `A1` 量到那只是載體的
    /// **註解半**：約束關鍵字同樣不進任何片段。八個構造全綠，其中
    /// `$defs.successResponse.required` 加一個不存在的 property 使 **success envelope
    /// 變成不可滿足**——一個沒有任何回應能通過驗證的協定，所有閘門全綠。裁決另量出
    /// 第九個載體：容器的 `type` 翻面（`X7`），所以「約束關鍵字」這個說法**還少講了
    /// 一個活的鍵**。
    ///
    /// `C-25` 自陳「殘差比洞窄即不誠實」——該理由適用於它自己，由同一作者更正。
    ///
    /// **fail-closed**：白名單是字面清單，新關鍵字進了 `KNOWN_KEYWORDS` 而沒有經條文
    /// 指派處置（摺入／釘定／禁絕），在容器上就自動不可帶。定價與 `C-25` 相同：
    /// **保證吵鬧，不保證不可能**。
    ///
    /// **殘差如實**：根節點 `$schema`／`$id`／`title` 的**值**只由 bundle 戳記承擔；
    /// 死 `$defs` 依 `C-35` (b) 的可達性斷言**不可存在**——`C-24` 殘差 (ii) 的
    /// 類別自此為空，不復為殘差（`C-36`）。`required` 的**次序**不入任何比對。
    #[test]
    fn adr0067_容器節點自身的鍵受逐類白名單與釘定所限() {
        // rev9 `A2`：`C-35` (b) 明文寫「**即 `ROOT_BRANCHES` 字面**」，理由就在同一句
        // 裡（「以免根段釘定與可達起點各自演化」）。先前這個 const 宣告在 `fn check`
        // 的 `is_root` 分支**內部**，斷言處根本不在作用域，於是可達起點是**第三份
        // 字面**——而此處的註解宣稱它是同一份。查核者以編譯錯誤否證了那句註解。
        //
        // 承重的不是散文的意圖，是散文對機器的**事實陳述**。提到函式外，兩處引用同一份。
        const ROOT_BRANCHES: [&str; 2] = ["#/$defs/successResponse", "#/$defs/errorResponse"];

        let root = repository_root();
        let schema = read_json(&root.join("schemas/protocol/v1/response.schema.json"));
        let mut offenders = Vec::new();
        let mut containers = 0usize;

        const OBJECT_KEYS: [&str; 4] = ["properties", "type", "required", "additionalProperties"];
        const ARRAY_KEYS: [&str; 5] = ["items", "type", "minItems", "maxItems", "uniqueItems"];
        const ROOT_KEYS: [&str; 5] = ["$schema", "$id", "title", "$defs", "oneOf"];

        fn check(
            node: &Value,
            where_: &str,
            is_root: bool,
            count: &mut usize,
            out: &mut Vec<String>,
        ) {
            if let Value::Object(map) = node {
                let structural: Vec<&str> = ["properties", "items", "oneOf", "anyOf", "$ref"]
                    .into_iter()
                    .filter(|key| map.contains_key(*key))
                    .collect();
                if is_root {
                    let keys: BTreeSet<&str> = map.keys().map(String::as_str).collect();
                    let expected: BTreeSet<&str> = ROOT_KEYS.into_iter().collect();
                    if keys != expected {
                        out.push(format!("{where_}：根節點的鍵集合不是釘定的五個：{keys:?}"));
                    }
                    // 根的 `oneOf` **恰為**兩個 envelope 的 `$ref` 分支。
                    //
                    // **不得先濾再比**（rev8 `A1`／`A2`）：先前此處以
                    // `filter_map(|b| b.get("$ref"))` 取出帶 `$ref` 的子清單再比對，
                    // 於是任何**不帶** `$ref` 的分支被靜默丟棄，該比較對任意數量的
                    // 非 `$ref` 分支恆真。實測 `Y2`（追加 `{"type": "string"}` 分支）
                    // 使**一個裸 JSON 字串成為合法 response** 而 18 根測試全綠。
                    //
                    // 同時釘定每個分支的**鍵集合恰為** `{"$ref"}`。根的兩個分支落在
                    // `$ref` 豁免（見下）與 `keys()` 域外的**交集**，是 `C-32` (iii)
                    // fail-closed 宣稱唯一的活出口（實測 `Y1`／`Y1b`／`Z5` 皆全綠）；
                    // 在此釘定即關閉該交集，`$ref` 豁免的其餘部分不受影響。
                    match map.get("oneOf").and_then(Value::as_array) {
                        Some(list) if list.len() == ROOT_BRANCHES.len() => {
                            for (index, branch) in list.iter().enumerate() {
                                let keys: Vec<&str> = branch
                                    .as_object()
                                    .map(|b| b.keys().map(String::as_str).collect())
                                    .unwrap_or_default();
                                if keys != ["$ref"] {
                                    out.push(format!(
                                        "{where_}.oneOf[{index}]：分支的鍵集合不是恰 \
                                         `{{$ref}}`：{keys:?}"
                                    ));
                                }
                                if branch.get("$ref") != Some(&Value::from(ROOT_BRANCHES[index])) {
                                    out.push(format!(
                                        "{where_}.oneOf[{index}]：$ref 不是釘定的 \
                                         `{}`：{:?}",
                                        ROOT_BRANCHES[index],
                                        branch.get("$ref")
                                    ));
                                }
                            }
                        }
                        other => out.push(format!(
                            "{where_}：根的 oneOf 不是釘定的兩個 envelope 分支：{other:?}"
                        )),
                    }
                } else if !structural.is_empty() {
                    *count += 1;
                    if structural.len() != 1 {
                        out.push(format!("{where_}：容器帶多於一個結構關鍵字 {structural:?}"));
                    }
                    let allowed: Option<&[&str]> = match structural[0] {
                        "properties" => Some(&OBJECT_KEYS),
                        "items" => Some(&ARRAY_KEYS),
                        "oneOf" | "anyOf" => None,
                        // `$ref` 節點：豁免的理由是**可見性**，不是全稱（`C-35` (a)）。
                        // `keys()` 走到的 `$ref` 節點，其兄弟鍵由 refSiblings 全數
                        // 入片段（rev6 `A1`）；文件根 `oneOf` 的兩個分支是 `$ref`
                        // 節點而 `keys()` 不走，本豁免對其**無可豁免**——其自身鍵
                        // 已由上方根節點臂釘定恰為 {`$ref`}（釘定強於不禁）。
                        // **`C-44` 取代原句**（退役句的字面見 `C-44` (i)，此處刻意
                        // 不複述：複述會使退役句計數與驗收 grep 把「指名它已退役」
                        // 誤計為活用——同一個陷阱本批已踩過一次，見條件 4 的改寫）。
                        // 原句要 `C-35` (b) 的全可達斷言與根節點鍵集釘定聯合強制
                        // 「所及皆被走」；**那兩道機器強制的是「可達」，從來不強制
                        // 「被走」**，二者全綠的現行 schema 上就有 17 個反例（rev11 `B1`）。
                        //
                        // 本豁免的健全性改繫於**逐域的指紋可見性**。現行 schema 的
                        // 73 個 `$ref` 節點分屬三域，各有其機器：`keys()` 所走的 54 個，
                        // 兄弟鍵由 refSiblings 入其列的片段（rev6 `A1`）；不走而落在
                        // 折疊列 `successResponse .result` 解析域的 17 個，兄弟鍵由
                        // `resolve_refs()` 的 `$refSiblings` 入該列的 `constraintSha256`，
                        // 動之即紅並列名該列；文件根的 2 個分支，兄弟鍵依上方釘定
                        // 不可存在。**三域窮盡**現行 schema 的 `$ref` 節點是**量測事實**，
                        // 不是結構全稱——逐節點定向構造 73/73 於戳記外紅（`C-44` (ii)）；
                        // schema 或遍歷變更後不自動保真，看管者是 `C-35` (b) 的全可達
                        // 斷言與 `C-45` 的重測義務，其外全稱未立（`C-39` (ii)）。
                        _ => Some(&[]),
                    };
                    if structural[0] == "$ref" {
                        // 不禁；`C-32` (ii) 明文
                    } else if let Some(allowed) = allowed {
                        for key in map.keys() {
                            if !allowed.contains(&key.as_str()) {
                                out.push(format!("{where_}：容器不得帶 `{key}`"));
                            }
                        }
                        if structural[0] == "properties" {
                            // **不得假設 `type` 是字串**（rev8 `A1`）：JSON Schema
                            // 2020-12 允許型別**陣列**，而 `as_str()` 對 `["object",
                            // "array"]` 回 `None`，於是 `if let` 整個不進入——不是
                            // 判為不合，是**不判**。條文寫「`type` 若在須為
                            // `"object"`」，陣列型的 `type` 明明在。實測五個位置
                            // （含**兩個 envelope**）全綠，且 repo 自己的
                            // `StrictSchema` 在編修後接受 `[]` 作為 `provenance`。
                            // 直接比整個值即涵蓋陣列型與任何其他 JSON 型別。
                            if let Some(t) = map.get("type") {
                                if t != &Value::from("object") {
                                    out.push(format!("{where_}：object 容器的 type 為 `{t}`"));
                                }
                            }
                            let names: BTreeSet<&str> = map["properties"]
                                .as_object()
                                .map(|p| p.keys().map(String::as_str).collect())
                                .unwrap_or_default();
                            let required: Vec<&str> = map
                                .get("required")
                                .and_then(Value::as_array)
                                .map(|l| l.iter().filter_map(Value::as_str).collect())
                                .unwrap_or_default();
                            let unique: BTreeSet<&str> = required.iter().copied().collect();
                            if unique.len() != required.len() {
                                out.push(format!("{where_}：required 有重複成員"));
                            }
                            for name in &required {
                                if !names.contains(name) {
                                    out.push(format!(
                                        "{where_}：required 含非 properties 成員 `{name}`"
                                    ));
                                }
                            }
                        } else if let Some(t) = map.get("type") {
                            // 同 rev8 `A1`：比整個值，不假設字串。
                            if t != &Value::from("array") {
                                out.push(format!("{where_}：array 容器的 type 為 `{t}`"));
                            }
                        }
                    } else {
                        // 組合容器：自身鍵恰該一鍵。
                        if map.len() != 1 {
                            let keys: Vec<&str> = map.keys().map(String::as_str).collect();
                            out.push(format!("{where_}：組合容器帶額外的鍵 {keys:?}"));
                        }
                    }
                }
                for (key, value) in map {
                    if key == "properties" || key == "$defs" {
                        if let Some(children) = value.as_object() {
                            for (name, child) in children {
                                check(child, &format!("{where_}.{name}"), false, count, out);
                            }
                        }
                    } else if matches!(key.as_str(), "oneOf" | "anyOf" | "items") {
                        check(value, &format!("{where_}.{key}"), false, count, out);
                    }
                }
            } else if let Value::Array(items) = node {
                for (index, item) in items.iter().enumerate() {
                    check(item, &format!("{where_}[{index}]"), false, count, out);
                }
            }
        }
        check(&schema, "#", true, &mut containers, &mut offenders);
        // rev8 `B4`：`> 40` 遠鬆於實況，容得下一個把遍歷砍掉三分之二的改動而不紅。
        // 逐類普查數字（object 49／array 23／組合 8／`$ref` 73／含根合計 153；
        // 本計數器不含根，故為 152）已凍結於 `reviews/LEDGER.md` 且可由
        // `probes/2026-08-23-adr-0067-classification-r02/enumerate_keys_r02.py`
        // 之外的獨立普查重導——rev8 查核方即以自建 visitor 重導相符。改為**相等**。
        assert_eq!(
            containers, 157,
            "走到 {containers} 個容器，凍結值 157——掃描域變了就要重新普查，不是放寬哨兵"
        );
        assert!(
            offenders.is_empty(),
            "以下容器節點帶了白名單外或違反釘定的鍵（`C-32`）：{offenders:#?}"
        );

        // `C-35` (b)：`$defs` 全可達斷言。
        //
        // `C-35` (a) 把 `C-32` (ii) 的 `$ref` 豁免理由自**假的全稱**改為受限句——
        // 而該受限句本身又被 rev11 `B1` 量測為假（17 個反例），現由 `C-44` 取代：
        // 豁免的健全性繫於三域的指紋可見性，不繫於「皆為 `keys()` 所走」。
        // 本斷言在其中承擔的是「脫離可達域」那一類。下段的縫界量測仍然有效：裁決自建 `S1`（`$defs` 加只帶 `pattern` 的死葉）與 `S1b`（只帶
        // `description`）實測**全綠**——不帶 audit 觸發鍵的死葉，落在 `audited`
        // 相等（317）與 `containers` 相等（152）兩個哨兵之間的縫（對照組 `S1c`
        // 帶 `const`、`S1d` 是 `$ref` 容器，兩者既紅）。一旦後續批次讓一個含 `$ref`
        // 的子樹脫離可達域，受限句對其中節點再度為假而無任何機器現形。
        //
        // 故受限句的健全性條件**不以散文承擔**：自根節點釘定的兩 envelope 沿五個
        // 結構關鍵字取閉包，須涵蓋 `$defs` 的每一項；不可達即紅並列名。
        //
        // 如實登錄（`C-41`，取代 `C-35` (b) 原句）：**機器不直接對帳兩個遍歷**——
        // 可達域與 `keys()` 所走域是兩個獨立實作，其同延**不由讀碼承擔，由域的圍欄
        // 承擔**。原句的依據是「`walk()` 對 `$ref` 摺兄弟鍵」，而**摺不是走**：
        // `walk()` 遇 `$ref` 解析後即返回，兄弟鍵只進指紋；`collect_refs` 在同一節點
        // 記下 `$ref` 後**續走**它的 `properties`／`items`／`oneOf`／`anyOf`。
        //
        // **已量測的分歧來源有二**（`C-45` 取代 `C-41` (i) 的「恰為」刻畫——那句漏了
        // 折疊，而折疊在它作成當日就在源碼裡）：
        //
        // 其一，`$ref` 臂的**摺**——「同一節點帶第二個結構關鍵字」這一類，在 walker
        // 全綠的 schema 上由 `C-32` 的恰一／白名單斷言紅並**列名該節點**
        // （`T-K1`／`T-K2` 為 count-stable 構造，實測不倚賴 `containers`／`audited`
        // 凍結計數），`properties` 側另由 `C-10` 的封閉斷言列名。
        //
        // 其二，折疊列的**跳過**——`keys()` 對 `successResponse` 的 `result` 屬性
        // 不呼叫 `walk()`，其域內的 `$ref` 節點不在所走域，兄弟鍵由折疊列的
        // `constraintSha256` 承擔（`C-44` (ii) 的構造列名該列）。
        //
        // **本註不宣稱此二來源窮盡分歧之類**——`C-35` (b) 原句與 `C-41` (i) 先後兩假
        // 都生於那個句形。健全性繫於 `C-44` 的三域指紋涵蓋與 `C-35` (b) 的全可達斷言，
        // 兩者皆機器強制且各有紅路徑。
        //
        // 此為對兩實作**現行**下降臂的結構論證，僅覆蓋現行五個結構關鍵字：任何使
        // 任一遍歷新增、刪除或變更下降鍵的批次，**須同批同步另一遍歷並重測本分歧類**
        // （`T-K1`／`T-K2` 是現成構造）；違之即假全稱復發。
        fn collect_refs(node: &Value, out: &mut Vec<String>) {
            match node {
                Value::Object(map) => {
                    if let Some(Value::String(target)) = map.get("$ref") {
                        if let Some(name) = target.strip_prefix("#/$defs/") {
                            out.push(name.to_owned());
                        }
                    }
                    for (key, value) in map {
                        match key.as_str() {
                            "properties" => {
                                if let Some(children) = value.as_object() {
                                    for child in children.values() {
                                        collect_refs(child, out);
                                    }
                                }
                            }
                            "items" | "oneOf" | "anyOf" => collect_refs(value, out),
                            _ => {}
                        }
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        collect_refs(item, out);
                    }
                }
                _ => {}
            }
        }

        let defs = schema["$defs"].as_object().expect("$defs 必須是 object");
        // 起點即根節點釘定的同一字面（`ROOT_BRANCHES`）——條文明文要求，
        // 以免根段釘定與可達起點各自演化。
        let mut reached: BTreeSet<String> = BTreeSet::new();
        // rev9 `A2`：起點由 `ROOT_BRANCHES` 導出，不是第三份字面。
        let mut pending: Vec<String> = ROOT_BRANCHES
            .iter()
            .map(|target| {
                target
                    .strip_prefix("#/$defs/")
                    .expect("`ROOT_BRANCHES` 的每一項須為 `#/$defs/` 形式")
                    .to_owned()
            })
            .collect();
        // rev9 `A2` 的 `R5c`：起點若含 `$defs` 內不存在的名字，`defs.get()` 回 `None`
        // 而**靜默略過**——舊碼下把任一死項名加進起點即可關掉整道斷言，18 根測試全綠。
        //
        // **本斷言是活的守衛，紅路徑已實測並封存**（`R5d`，
        // `probes/2026-08-24-adr-0067-rev4-b-class/red_paths.py`）：把 `$defs` 鍵
        // `errorResponse` 改名 `errorResponseZZ` 而不動根 `oneOf` 的 `$ref` 字串，
        // 根釘定與 `containers == 152` 皆綠，本斷言第一個開火並列名（rev9 收尾曾
        // 登錄本斷言「觸及不到——每一條通往它的路都被更早的斷言擋住」；該全稱取
        // 自兩個樣本，經 `R5d` 否證，更正見
        // `2026-08-24-fable-verdict-adr-0067-c35b-dead-assertion.md` `C-38`）。
        // 被擋的三路經再測屬實：`R5b`／`R5c` 各由根 `oneOf` 釘定在共用字面下擋住，
        // 「`$defs` 移除根分支所指的定義」由 `containers == 152` 擋住——共用字面
        // 關掉的是「改起點而不同時改根」的類；「改 `$defs` 鍵而不動起點」不在其內，
        // 已測實例（`R5d`）由本斷言第一個看見。
        for name in &pending {
            assert!(
                defs.contains_key(name),
                "可達起點 `{name}` 不在 `$defs` 內——起點與 schema 已各自演化（rev9 `A2`）"
            );
        }
        while let Some(name) = pending.pop() {
            if !reached.insert(name.clone()) {
                continue;
            }
            if let Some(definition) = defs.get(&name) {
                let mut found = Vec::new();
                collect_refs(definition, &mut found);
                pending.extend(found);
            }
        }
        let dead: Vec<&str> = defs
            .keys()
            .map(String::as_str)
            .filter(|name| !reached.contains(*name))
            .collect();
        assert!(
            dead.is_empty(),
            "以下 `$defs` 項自兩 envelope 不可達（`C-35` (b)）：{dead:?}——\
             死 `$defs` 使 `C-32` (ii) 的受限豁免句可靜默轉假；\
             欲存置刻意的死項，先以 ADR／條文豁免，不得先放"
        );
    }

    /// `C-25`：文件根節點以外的容器 object 節點不得帶 `description`／`title`。
    ///
    /// **本條由 `C-32` 泛化**：容器自身鍵已全類關閉。`C-25` 的斷言與紅路徑維持效力
    /// （刻意冗餘），本條保留為註解半的專屬紅燈訊息。
    ///
    /// `M11` 量到的缺口：容器節點自身的註解關鍵字不入任何列的片段，於是可以改而
    /// 全綠。裁決**否決了工單的二分**（擴充片段定義／登錄第四項殘差）——盲區比
    /// 「envelope 層」寬（`$defs.error`／`$defs.provenance` 同型構造亦全綠），
    /// 一個「envelope 層」的殘差會**比洞窄**。
    ///
    /// 處置改為**禁絕載體**：不讓語意寫在看不見的地方。想在容器層承載語意，得先
    /// 以 ADR 擴充可見性機制（如祖先摺入），不得先放文字——本條使該需求必然吵鬧
    /// （ADR-0034「出現即拒」同型）。現行 schema 零實例，落地不紅。
    #[test]
    fn adr0067_容器節點不得帶註解關鍵字() {
        let root = repository_root();
        let schema = read_json(&root.join("schemas/protocol/v1/response.schema.json"));
        let mut offenders = Vec::new();

        fn visit(node: &Value, where_: &str, is_root: bool, out: &mut Vec<String>) {
            if let Value::Object(map) = node {
                let container = ["properties", "items", "oneOf", "anyOf", "$ref"]
                    .iter()
                    .any(|key| map.contains_key(*key));
                if container && !is_root {
                    for annotation in ["description", "title"] {
                        if map.contains_key(annotation) {
                            out.push(format!("{where_}：容器節點帶 `{annotation}`"));
                        }
                    }
                }
                for (key, value) in map {
                    if key == "properties" || key == "$defs" {
                        if let Some(children) = value.as_object() {
                            for (name, child) in children {
                                visit(child, &format!("{where_}.{name}"), false, out);
                            }
                        }
                    } else if matches!(key.as_str(), "oneOf" | "anyOf" | "items") {
                        visit(value, &format!("{where_}.{key}"), false, out);
                    }
                }
            } else if let Value::Array(items) = node {
                for (index, item) in items.iter().enumerate() {
                    visit(item, &format!("{where_}[{index}]"), false, out);
                }
            }
        }
        visit(&schema, "#", true, &mut offenders);
        assert!(
            offenders.is_empty(),
            "以下容器節點帶註解關鍵字——其文字不入任何列的片段，改之全綠（`C-25`）：{offenders:#?}"
        );
    }

    /// 成分與出面兩個 `clause` 域是閉集，逐一列出——**不用前綴比對**。
    ///
    /// `adr-0067-rev5-review.md` 的 `B1`：舊版用 `starts_with("§2.1 成分")` 與
    /// `starts_with("§2.3 (")`，於是 19 列可以指向 `§2.1 成分 99`／`§2.3 (zzz)`
    /// 這種不存在的條文而 63 根全綠——而那一根測試的 doc comment 宣稱的正是
    /// 「不得是自由字串」。
    const COMPONENT_CLAUSES: [&str; 5] = [
        "§2.1 成分 1",
        "§2.1 成分 2",
        "§2.1 成分 3",
        "§2.1 成分 4",
        "§2.1 成分 5",
    ];
    const OUT_OF_SURFACE_CLAUSES: [&str; 6] = [
        "§2.3 (a)",
        "§2.3 (b)",
        "§2.3 (c)",
        "§2.3 (d)",
        "§2.3 (d′)",
        "§2.3 (d″)",
    ];

    /// `K-12`：表內實際出現的管道名與源碼名冊**雙向相等**。
    ///
    /// 與 `attribution_is_valid()` 的開放族形狀判定**故意分立**：形狀合法性
    /// （`channel:` 後非空）與名冊成員資格是兩道獨立斷言。前者讓 ADR 開放新管道，
    /// 後者讓每一個實際用上的名經過一次源碼 diff 與條文引註——`KNOWN_CLAUSES`
    /// 對 `clause` 欄做的正是同一件事。
    ///
    /// 這一條擋的是**打錯字**與**未經條文的新管道**：兩者在本條之前都全綠。
    #[test]
    fn adr0067_表內的管道名與源碼名冊雙向相等() {
        let (table, _) = table_and_keys();
        let in_table: BTreeSet<String> = table["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .filter_map(|row| {
                row["attribution"]
                    .as_str()
                    .expect("attribution")
                    .strip_prefix("channel:")
                    .map(str::to_owned)
            })
            .collect();
        let roster: BTreeSet<String> = KNOWN_CHANNELS
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect();
        assert_eq!(
            in_table, roster,
            "歸類表內的管道名與 KNOWN_CHANNELS 不符——雙向；\
             新增一個管道名或改動既有名都必須同批修改測試源碼（`K-12`）"
        );
        // `adr-0067-rev5-review.md` 的 `B3`（`K-12` 第三問的直接回答）：註只被檢查
        // 非空，於是可以寫任何字串。名冊的價值在於每一項都**指得出真實出處**，
        // 「非空」離那個宣稱還很遠。條文名以既有的 `KNOWN_CLAUSES` 域為準。
        for (name, clause) in KNOWN_CHANNELS {
            assert!(!name.is_empty(), "名冊項的管道名為空");
            for cited in clause.split('／') {
                assert!(
                    KNOWN_CLAUSES.contains(&cited)
                        || COMPONENT_CLAUSES.contains(&cited)
                        || OUT_OF_SURFACE_CLAUSES.contains(&cited),
                    "名冊項 `{name}` 的條文註 `{cited}` 不是一條真實條文"
                );
            }
        }
    }

    /// `C-22`：宣告的每一個歸屬值都必須至少有一列；宣告而零成員的類不得存在。
    ///
    /// `B9` 的雙向相等**必要而不充分**：它驗兩份清單一致，不驗任一個值有成員。
    /// 見證不是推想的——`outside:c` 在本批之前就是宣告而零列，`B9` 已落地並與它
    /// 共存全綠。空類唯一的實效是讓一個觀測量的歸屬停在散文裡，而填格本來就是
    /// ADR-0071 §2.0 的保留行為，「預留形狀」預授權不了任何東西（`C-22`）。
    ///
    /// 攻擊構造（裁決 §4.4）：向表的 `attributionValues` 與 walker 白名單**同時**
    /// 加一個無列的值——`B9` 綠（兩清單一致），本條紅。兩道機制刻意冗餘。
    #[test]
    fn adr0067_宣告的每個歸屬值都至少有一列() {
        let (table, _) = table_and_keys();
        let used: BTreeSet<&str> = table["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|row| row["attribution"].as_str().expect("attribution"))
            .collect();
        let empty: Vec<&str> = table["attributionValues"]
            .as_array()
            .expect("attributionValues")
            .iter()
            .map(|value| value.as_str().expect("attributionValues 項不是字串"))
            .filter(|value| *value != CHANNEL_FAMILY_LITERAL)
            .filter(|value| !used.contains(value))
            .collect();
        assert!(
            empty.is_empty(),
            "以下歸屬值已宣告卻零列——`C-22` 禁止宣告而零成員的類：{empty:#?}"
        );
    }

    /// `C-11`：每一個非 `required` 的 property 都必須有一列 `PRESENCE`。
    ///
    /// 這一條由 walker 以 required 差集**機械強制**，不是靠人記得加。
    #[test]
    fn adr0067_每個optional_property都有存在性列() {
        let (table, keys) = table_and_keys();
        let rows = table_rows(&table);
        let expected: BTreeSet<&Key> = keys
            .iter()
            .filter(|key| key.variant.starts_with("PRESENCE"))
            .collect();
        assert!(
            !expected.is_empty(),
            "walker 一個 PRESENCE 列都沒枚舉出來——required 差集失效，本條會空洞地通過"
        );
        let missing: Vec<&&Key> = expected
            .iter()
            .filter(|key| !rows.contains_key(**key))
            .collect();
        assert!(missing.is_empty(), "缺存在性列：{missing:#?}");
    }

    /// `C-10`：封閉前提由本 walker 斷言，**涵蓋整份文件**，不繼承 `verify-protocol`。
    ///
    /// 這一條**不**與其他五條共用遍歷。`keys()` 只走版本面所及之處；把封閉斷言
    /// 掛在它身上會使斷言的域縮成枚舉的域——舊版因此只覆蓋 49 個 `$defs` 中的
    /// 38 個，而 `$defs.capabilities` 內的三個 `uniqueItems` 從未被看見
    /// （`adr-0067-rev4-review.md` 的 `A1`）。
    #[test]
    fn adr0067_整份response_schema的封閉前提由walker自行斷言() {
        let root = repository_root();
        let schema = read_json(&root.join("schemas/protocol/v1/response.schema.json"));
        let walker = Walker::new(&schema).expect("建立 walker");
        let audited = walker
            .audit_document(&schema)
            .expect("response schema 未通過封閉／組合子斷言");
        let defs = schema["$defs"].as_object().expect("$defs").len();
        // rev8 `B4`：`> defs` 同樣遠鬆於實況。先留下該不變量（遍歷至少要比
        // `$defs` 多），再加**相等**的釘定；兩道並存是刻意的——前者說明意圖，
        // 後者才擋得住縮小遍歷的改動。凍結值變動即須重新普查並在 ledger 更新。
        assert!(
            audited > defs,
            "只稽核了 {audited} 個 node，$defs 就有 {defs} 個——遍歷沒有涵蓋整份文件"
        );
        assert_eq!(
            audited, 330,
            "稽核了 {audited} 個 node，凍結值 330——遍歷域變了就要重新普查，不是放寬哨兵"
        );
    }
}
