# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0084 §4：`repair` **commit** 回應之 `renamed` 的驗收 gate。

判準 1（忠實）與判準 2（存在）共用同一批見證，故同檔。

**母體是 registry 的 (production 修復操作 × 其宣告的 styleFamily) 笛卡兒積**，
自 `schemas/operations/registry.json` 解析——不是手抄的操作名清單，也不是每個操作
一筆手抄樣本。registry 新增一個 family（或一個 production 操作）而見證表沒跟上，
`test_見證表的鍵集等於registry宣告的笛卡兒積` 即紅：見證表不得比母體窄。

**忠實的量具是 artifact，不是工具自報**：
`experiments/EXP-P7-042-adr-0079-production-landing/probe/derive_pairs.py`
自輸入與輸出的 `styles.xml` 獨立導出宣告序列，與 `odf-core` 零共用程式碼；
其檔案雜湊在此釘住（封存實驗內的檔案，被改動即紅）。

**量具的前提是可查的，不是假定的**：`derive_pairs.py` 的 `order` 數的是
`office:styles` 的**元素**子節點，`crates/odf-core/src/repair.rs` 的
`declaration_site_key()` 數的是 xot 的**全部**子節點。兩者只在 `office:styles`
內沒有字元資料時相等。`oracle_domain()` 逐份見證檢查這個前提並在不成立時
**明確失敗**——量具在自己無定義的地方回報物件錯了，量到的是量具不是物件。

**為什麼承載者是 host 而不是工具**：`required` 這個關鍵字本身不會讓任何東西轉紅
——工具端不自驗回應。真正轉紅的是參考 host（`odf_rs_lab/protocol.py` 對每個回應
驗 `response.schema.json`，不合即 `HOST_RESPONSE_SCHEMA_INVALID`）。故本檔的每一次
`invoke()` 成功返回，即回應通過 response schema 驗證這件事已行使。

見證的兩個規模要件，由 `test_見證序列具有排序辨別力與規模` 自身斷言（不靠註解）：

1. 改名見證的序列長度 ≥ `WITNESS_MIN_PAIRS`——序列愈短，愈多變換在它上面是恆等。
2. 該序列**不是**任一欄位的升冪序，也不是任一欄位的降冪序；欄位集合自
   `response.schema.json` 的 `renamed.items.required` 取，不是手抄的三個名字。
   少了這一條，`sort_by(old_name)`／`sort_by(new_name)`／`sort_by(site)` 在見證上
   都是恆等變換，序列恆等的判準對它們空真通過。

`rename_converted_named_styles` 與 `delete_unused_converted_named_styles` 動的是
`styles.xml` 的具名宣告，而 `tools/build_repair_fixtures.py` 只替換 `content.xml`
——`fixtures/p7/repair/` 因此沒有它們的 fixture。本檔沿用該產生器的**方法**
（自鎖定 base 複製、只換受改 part、其餘 entry 與 ZIP metadata 以
`copy.copy(ZipInfo)` 沿用）於**執行期**生成，不落 `fixtures/`
——與 `test_reference_scan_domain.py` 同一慣例。
"""
import copy
import hashlib
import importlib.util
import itertools
import json
import os
import pathlib
import shutil
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
FIXTURES = ROOT / "fixtures/p7/repair"
BASE = ROOT / "fixtures/p7/corpus/P7-ODT-STYLE-CHAIN.odt"

REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())
RESPONSE_SCHEMA = json.loads(
    (ROOT / "schemas/protocol/v1/response.schema.json").read_text()
)
# `renamed` 元素的欄位集合——**自 schema 取**。`additionalProperties: false`
# 加上 required 三欄使這個集合封閉；手抄它就是把封閉的東西抄成鏡像。
PAIR_KEYS = tuple(
    RESPONSE_SCHEMA["$defs"]["repairCommitOperationStatus"]["properties"]["renamed"][
        "items"
    ]["required"]
)

OFFICE = "{urn:oasis:names:tc:opendocument:xmlns:office:1.0}"
STYLE = "{urn:oasis:names:tc:opendocument:xmlns:style:1.0}"

# 判準 1 的量具。**封存實驗內的檔案，唯讀引用**：以雜湊釘住，量具一旦被改動
# 本測試即紅——證據不可覆寫的紀律在這裡也是測試的前提。
DERIVE_PAIRS = (
    ROOT
    / "tests/host/support/derive_pairs.py"
)
DERIVE_PAIRS_SHA256 = "67d786b5eabd4302392b1d9acfebca09889ae24ef91ead7b4faccbe51c80349e"

# 見證規模與組成。99 個被引用的轉換指紋具名樣式 ⇒ 99 個改名對，宣告索引 10–111
# （未被引用的三個孤兒樣式佔 107–109）。
# 三件事各自承重：
#   * 99 > 64：`truncate(64)` 這一類無聲設上限的變換在見證上非恆等。
#     **明記其界限**：`truncate(k)`（k ≥ 99）在本見證上仍是恆等變換，見 §4 殘餘。
#   * 索引跨過 100：`site` 字串的字典序因此不等於文件序（`|100|` 排在 `|11|` 前），
#     `sort_by(site)` 於是非恆等。索引若全為兩位數，字典序等於文件序，該變換空真通過。
#   * **三種舊名形狀與兩支新名臂同時出現在同一份見證裡**。第三稿的見證只有
#     `WW8Num*` 與 fallback 一臂，於是一個
#     `.filter(|s| s.old_name.starts_with("WW8Num"))` 在序列化邊界上通過全部判準
#     ——它對那份見證是恆等變換。分支的**成員資格**住在 `crates/odf-core/src/repair.rs`
#     （見 `OLD_NAME_SHAPES`／`NEW_NAME_ARMS` 的 docstring），是鏡像，§4.7 登錄。
WITNESS_WW_UNDERSCORE = 48
WITNESS_WW8NUM = 48
WITNESS_UNREFERENCED = 3
WITNESS_MIN_PAIRS = 65

# 見證所建的舊名形狀與新名臂。**成員資格住在本檔**（見證是本檔生成的），故這兩張
# 表對「見證是否覆蓋自己所建的形狀」封閉；它們與 `repair.rs` 兩個程式碼母體之間的
# **對應**才是鏡像——那是量測，不是硬條件，§4.7 逐項登錄。
#   舊名：`matches_converted_fingerprint()`（`crates/odf-core/src/repair.rs:491-495`）
#   新名：`assign_renamed_names()`（同檔 `:2983-3013`）
OLD_NAME_SHAPES = {
    "WW_": lambda name: name.startswith("WW_"),
    "WW8Num": lambda name: name.startswith("WW8Num"),
    "List_20_Paragraph": lambda name: name == "List_20_Paragraph",
}
NEW_NAME_ARMS = {
    "fallback": lambda name: name.startswith("ConvertedStyle"),
    "readable": lambda name: not name.startswith("ConvertedStyle"),
}

REQUEST_SCHEMA = json.loads(
    (ROOT / "schemas/protocol/v1/request.schema.json").read_text()
)


def request_option_axes(options: dict | None = None) -> dict[str, list]:
    """`repairCommitOptions` 的每一條 request 形狀軸，自 request schema 解析。

    **自 request schema 解析，不手抄。** 第三稿的見證把 `validationProfile` 寫死為
    `strict-odf`，於是一個「非 `strict-odf` 就吐空序列」的引擎改動通過全部判準
    （覆核者 `a` 之 `B-2`／`M7`）。

    **軸的判準是「值空間有幾個可送的形狀」，不是「schema 用了哪個關鍵字」**：

    * `enum` 欄位——每個成員一個形狀；非 `required` 者另含 `None`（缺席也是形狀）。
    * **必填的 `const`**——只有一種形狀且恆被發出（`mode` 由 harness 補），不是軸。
    * **非必填的 `const`**——「在場／缺席」**兩種**形狀，**是二值軸**。

    最後一條是修正。原實作一律以 `continue` 略過 `const`，使非必填的 `const`
    屬性靜默離開涵蓋母體：`ADR-0085` 確認輪之覆核者 `a` 以端到端變異證實，
    加一個非必填 `const` 選項與一段「帶該選項即清空 `renamed`」的引擎改動之後，
    十二條判準與三支閘門全綠而 artifact 實改 99 個宣告、回應報 0 個。
    依裁決 `AU-4` 以一般維護落地——**該修正不為任何接受買到任何東西，
    不重開任何輪，亦不得被表述為「關閉了該發現」**。
    """
    if options is None:
        options = REQUEST_SCHEMA["$defs"]["repairCommitOptions"]
    required = set(options.get("required", ()))
    axes: dict[str, list] = {}
    for field, schema in options["properties"].items():
        if "const" in schema:
            if field in required:
                continue
            axes[field] = [schema["const"], None]
            continue
        assert "enum" in schema, (
            f"repairCommitOptions.{field} 既不是 enum 軸也不是 const 非軸——"
            "request_option_axes() 的分類必須涵蓋 properties 的每一個成員"
        )
        values = list(schema["enum"])
        if field not in required:
            values.append(None)
        axes[field] = values
    assert axes, "request schema 的 repairCommitOptions 沒有任何枚舉軸——解析錯了"
    return axes


REQUEST_AXES = request_option_axes()
AXIS_PRODUCT = [
    dict(zip(REQUEST_AXES, combination))
    for combination in itertools.product(*REQUEST_AXES.values())
]

STYLES_CLOSE = "</office:styles>"
TEXT_CLOSE = "</office:text>"
AUTO_CLOSE = "</office:automatic-styles>"


def production_repair_operations() -> dict[str, int]:
    """自 registry 解析 `production: true` 的修復操作——**不得手抄**。

    版本寫死的話，下一次升版時測試不會轉紅：它會被 protocol 的版本閘擋成
    `PROTOCOL_INVALID_REQUEST`，於是這裡改成在測舊版被拒，而它宣稱在測的
    東西一根都沒跑到（ADR-0066 落地時 9 個 host 測試同時如此）。
    """
    found: dict[str, int] = {}
    for entry in REGISTRY["repairOperations"]:
        if not entry.get("production"):
            continue
        name = entry["name"]
        assert name not in found, f"{name} 有多個 production 版本"
        found[name] = entry["operationVersion"]
    return found


def registry_domain() -> list[tuple[str, str | None]]:
    """母體：(production 修復操作 × registry 宣告的 styleFamily)。

    `styleFamily` 缺席者以 `None` 表示單一目標形狀。覆核者 `b` 的存活變異正是
    落在這個軸上——只測 `paragraph` 時，同一操作的 `text` 實例無人看。
    """
    out: list[tuple[str, str | None]] = []
    for entry in REGISTRY["repairOperations"]:
        if not entry.get("production"):
            continue
        for family in entry.get("styleFamily") or [None]:
            out.append((entry["name"], family))
    return sorted(out, key=lambda case: (case[0], case[1] or ""))


PRODUCTION = production_repair_operations()
DOMAIN = registry_domain()


def load_derive_pairs():
    actual = hashlib.sha256(DERIVE_PAIRS.read_bytes()).hexdigest()
    assert actual == DERIVE_PAIRS_SHA256, (
        f"derive_pairs.py 的雜湊變了（{actual}）——判準 1 的量具是封存實驗內的檔案，"
        "不得被改動"
    )
    spec = importlib.util.spec_from_file_location("adr0084_derive_pairs", DERIVE_PAIRS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def site_key(entry: dict) -> str:
    """判準 1 指名的轉換層：`derive_pairs.py` 的輸出 → `site` 字串。

    `site` 由 `crates/odf-core/src/repair.rs` 的 `declaration_site_key()` 產生，
    形狀為 `part|{namespace}local|family|index`；`derive_pairs.py` 的 `qname`
    已是 `{namespace}local`（`ElementTree` 的 tag 形式），`order` 是同一個
    `office:styles` 直下**元素**子節點的文件序。兩側的 `family` 缺席時皆為空字串。
    """
    return "styles.xml|{qname}|{family}|{order}".format(
        qname=entry["qname"], family=entry["family"] or "", order=entry["order"]
    )


def styles_holder_has_character_data(path: pathlib.Path) -> bool:
    """`office:styles` 內是否有字元資料——量具前提的可查形式。

    有的話，`derive_pairs.py` 的元素序與引擎的全子節點序不再相等，兩者不可比。
    **明記其盲點**：`ElementTree` 預設丟棄註解與處理指令，故那兩種節點造成的
    位移本函式看不見（§4 殘餘登錄）。
    """
    with zipfile.ZipFile(path) as archive:
        root = ET.fromstring(archive.read("styles.xml"))
    holder = root.find(OFFICE + "styles")
    if holder is None:
        return False
    if holder.text:
        return True
    return any(child.tail for child in holder)


def _repack(source: zipfile.ZipFile, dest: pathlib.Path, replaced: dict) -> None:
    with zipfile.ZipFile(dest, "w") as out:
        for info in source.infolist():
            payload = replaced.get(info.filename)
            payload = payload.encode() if payload is not None else source.read(info.filename)
            out.writestr(copy.copy(info), payload)


def converted_declarations() -> tuple[list[tuple[str, str | None]], list[str]]:
    """見證的宣告表：(名稱, display-name 或 None)，與其中被引用者。

    三種舊名形狀與兩支新名臂同時出現：帶 `style:display-name` 且該顯示名可淨化為
    合法生成名者走**可讀**臂，其餘走 `ConvertedStyle<n>` **fallback** 臂。
    `List_20_Paragraph` 是精確比對的一支，故只能有一個。
    """
    declared: list[tuple[str, str | None]] = []
    referenced: list[str] = []
    for index in range(1, WITNESS_WW_UNDERSCORE + 1):
        name = f"WW_A{index}"
        declared.append((name, f"Readable WW {index}" if index % 2 == 0 else None))
        referenced.append(name)
    for index in range(1, WITNESS_WW8NUM + 1):
        name = f"WW8Num{index}"
        declared.append((name, f"Readable Num {index}" if index % 3 == 0 else None))
        referenced.append(name)
    declared.append(("List_20_Paragraph", "List Paragraph"))
    referenced.append("List_20_Paragraph")
    for index in range(1, WITNESS_UNREFERENCED + 1):
        declared.append((f"WW8NumOrphan{index}", None))
    return declared, referenced


def build_converted_fixture(dest: pathlib.Path) -> None:
    """執行期生成帶轉換指紋具名樣式的 ODT——方法同 `tools/build_repair_fixtures.py`。

    被 content.xml 引用者 ⇒ 改名的目標；未被引用的 `WW8NumOrphan*` ⇒ 刪除的目標
    （`delete_unused_converted_named_styles` 那一格用同一份見證）。
    """
    declared, referenced = converted_declarations()
    declarations = "".join(
        f'<style:style style:name="{name}" style:family="paragraph"'
        f' style:parent-style-name="Standard"'
        + (f' style:display-name="{display}"' if display else "")
        + "/>"
        for name, display in declared
    )
    declarations += (
        '<style:style style:name="WW_TEXT1" style:family="text"/>'
        '<text:list-style '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" '
        'style:name="WW8NumList1">'
        '<text:list-level-style-bullet text:level="1" text:bullet-char="•"/>'
        '</text:list-style>'
    )
    body = "".join(
        f'<text:p text:style-name="{name}">converted reference</text:p>'
        for name in referenced
    )
    body += (
        '<text:p><text:span text:style-name="WW_TEXT1">'
        'converted text-family reference</text:span></text:p>'
        '<text:list text:style-name="WW8NumList1">'
        '<text:list-item><text:p>converted list-style reference</text:p></text:list-item>'
        '</text:list>'
    )
    with zipfile.ZipFile(BASE) as source:
        styles = source.read("styles.xml").decode()
        content = source.read("content.xml").decode()
        assert styles.count(STYLES_CLOSE) == 1
        assert content.count(TEXT_CLOSE) == 1
        styles = styles.replace(STYLES_CLOSE, declarations + STYLES_CLOSE, 1)
        content = content.replace(TEXT_CLOSE, body + TEXT_CLOSE, 1)
        _repack(source, dest, {"styles.xml": styles, "content.xml": content})


def build_text_converge_fixture(dest: pathlib.Path) -> None:
    """`text` family 的重複自動樣式群——`tools/build_repair_fixtures.py` 沒有的形狀。

    三個 byte 相同的 `text` family 自動樣式，各有使用者 ⇒ canonical 之外的兩個
    的引用可收斂。registry 宣告 `converge_duplicate_automatic_styles` 支援
    `text`，母體有這一格，見證表就必須有對應的一份。
    """
    styles = "".join(
        f'<style:style style:name="{name}" style:family="text">'
        '<style:text-properties fo:font-weight="bold"/></style:style>'
        for name in ("CONVT-A", "CONVT-B", "CONVT-C")
    )
    body = (
        "<text:p>"
        '<text:span text:style-name="CONVT-A">a</text:span>'
        '<text:span text:style-name="CONVT-B">b</text:span>'
        '<text:span text:style-name="CONVT-C">c</text:span>'
        '<text:span text:style-name="CONVT-C">d</text:span>'
        "</text:p>"
    )
    with zipfile.ZipFile(BASE) as source:
        content = source.read("content.xml").decode()
        assert content.count(AUTO_CLOSE) == 1
        assert content.count(TEXT_CLOSE) == 1
        content = content.replace(AUTO_CLOSE, styles + AUTO_CLOSE, 1)
        content = content.replace(TEXT_CLOSE, body + TEXT_CLOSE, 1)
        _repack(source, dest, {"content.xml": content})


def copy_fixture(name: str):
    def build(dest: pathlib.Path) -> None:
        shutil.copyfile(FIXTURES / name, dest)

    return build


# 逐 (操作, styleFamily) 的見證。**鍵集合必須等於 registry 宣告的笛卡兒積**，
# 由 `test_見證表的鍵集等於registry宣告的笛卡兒積` 強制。
WITNESSES: dict[tuple[str, str | None], object] = {
    ("delete_unused_automatic_styles", "paragraph"): copy_fixture("P7-REPAIR-ORPHANS.odt"),
    ("delete_unused_automatic_styles", "text"): copy_fixture("P7-REPAIR-TEXT-ORPHANS.odt"),
    # ADR-0098 §2.1：registry v9 宣告 (delete, table-cell)；見證取 §2.6 第 1 列之 fixture。
    ("delete_unused_automatic_styles", "table-cell"): copy_fixture("P7-ADR0098-CELL-ROW01-ORPHAN.odt"),
    ("converge_duplicate_automatic_styles", "paragraph"): copy_fixture("P7-REPAIR-CONVERGE.odt"),
    ("converge_duplicate_automatic_styles", "text"): build_text_converge_fixture,
    # ADR-0097 §2.1：registry v12 宣告 (converge, table-cell)；見證取 §2.6 第 1 列之 fixture。
    ("converge_duplicate_automatic_styles", "table-cell"): copy_fixture("P7-ADR0097-CELL-CONVERGE.odt"),
    ("delete_unused_converted_named_styles", None): build_converted_fixture,
    ("rename_converted_named_styles", None): build_converted_fixture,
}


# 實際發出的執行清單。每一格 registry 見證跑一次（request 選項自軸的笛卡兒積
# **機械輪派**，不是手挑），**再加上**改名那一格跑遍整個軸積——因為改名是唯一
# 回應內容非空的一格，只在空回應上覆蓋各軸等於空真覆蓋。
def planned_runs() -> list[tuple]:
    runs: list[tuple] = []
    for index, (name, family) in enumerate(DOMAIN):
        options = AXIS_PRODUCT[index % len(AXIS_PRODUCT)]
        runs.append((name, family, tuple(sorted(options.items()))))
    for options in AXIS_PRODUCT:
        key = ("rename_converted_named_styles", None, tuple(sorted(options.items())))
        if key not in runs:
            runs.append(key)
    return runs


RUNS = planned_runs()


class Cycle:
    """一次 plan→commit 的全部產物，供各根測試共用（見證只跑一次）。"""

    def __init__(self, name, family, options, source, output, plan, commit):
        self.name = name
        self.family = family
        self.options = options
        self.source = source
        self.output = output
        self.plan = plan
        self.commit = commit

    @property
    def operation(self) -> dict:
        return self.commit["result"]["operations"][0]

    @property
    def reported(self) -> list[dict]:
        return self.operation["renamed"]


class RepairRenamePairsTests(unittest.TestCase):
    temporary: tempfile.TemporaryDirectory
    cycles: dict[tuple[str, str | None], Cycle]
    derive_pairs = None

    @classmethod
    def setUpClass(cls) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            raise unittest.SkipTest("先建置 odf-tool binary")
        cls.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-rename-pairs-")
        workspace = pathlib.Path(cls.temporary.name).resolve()
        (workspace / "output").mkdir()
        host = RustToolHost(ToolConfig.create(BINARY.resolve(), workspace, ROOT.resolve()))
        cls.derive_pairs = load_derive_pairs()
        cls.cycles = {}
        for run in RUNS:
            cls.cycles[run] = cls._run_cycle(host, workspace, run)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    @staticmethod
    def _request(name, family, options, source_name, output_name, source_sha256, mode,
                 plan_sha256=None) -> dict:
        target = {"documentFamily": "text", "scope": "document"}
        if family is not None:
            target["styleFamily"] = family
        # 軸值為 None 者＝該欄位缺席，也是 schema 承認的一個 request 形狀。
        emitted = {field: value for field, value in options.items() if value is not None}
        value = {
            "protocolVersion": 1,
            "requestId": f"adr0084-{mode}",
            "action": "repair",
            "source": source_name,
            "expectedSourceSha256": source_sha256,
            "output": output_name,
            "operations": [
                {
                    "name": name,
                    "operationVersion": PRODUCTION[name],
                    "target": target,
                    "arguments": {},
                }
            ],
            "options": {**emitted, "mode": mode},
        }
        if plan_sha256 is not None:
            value["expectedPlanSha256"] = plan_sha256
        return value

    @classmethod
    def _run_cycle(cls, host, workspace, run) -> Cycle:
        """一次 plan→commit。

        `invoke()` 本身即回應通過 `response.schema.json` 驗證：不合會以
        `HOST_RESPONSE_SCHEMA_INVALID` 拋出，測試不必自己再驗一次。
        """
        name, family, option_items = run
        case = (name, family)
        options = dict(option_items)
        assert case in WITNESSES, (
            f"registry 宣告了 {case} 而見證表沒有這一格——見證表不得比母體窄"
        )
        slug = "-".join([name, family or "none"]
                        + [str(value) for _, value in sorted(options.items())])
        source = workspace / f"{slug}.odt"
        output = workspace / "output" / f"{slug}.odt"
        WITNESSES[case](source)
        source_sha256 = hashlib.sha256(source.read_bytes()).hexdigest()
        plan = host.invoke(
            cls._request(name, family, options, source.name, f"output/{output.name}",
                         source_sha256, "plan")
        )
        assert plan.exit_code == 0, plan.response
        commit = host.invoke(
            cls._request(name, family, options, source.name, f"output/{output.name}",
                         source_sha256, "commit",
                         plan_sha256=plan.response["result"]["planSha256"])
        )
        assert commit.exit_code == 0, commit.response
        return Cycle(name, family, options, source, output, plan.response, commit.response)

    # ---- 量具的定義域 -------------------------------------------------

    def introduced_names(self, cycle: Cycle) -> set[str]:
        """輸出的 `office:styles` 有、輸入沒有的具名樣式名。

        **無前提的量具**：不需要宣告數或站點鍵在改寫前後對齊，故在
        `oracle_domain()` 無定義的那一格上仍然可用。改名是引入新名的唯一途徑
        （新名取自 `occupied` 之外），所以這個集合恰是該次執行的 `newName` 集合。
        """
        before = {entry["name"] for entry in self.derive_pairs.declarations(str(cycle.source))}
        after = {entry["name"] for entry in self.derive_pairs.declarations(str(cycle.output))}
        return after - before

    def oracle_domain(self, cycle: Cycle) -> list[dict] | None:
        """回傳獨立導出的序列；量具在該見證上無定義時回傳 `None`。

        兩種無定義分開處置，理由不同：

        * **`office:styles` 內有字元資料** ⇒ 兩側的索引定義不再相等。這是見證
          自身的性質，本檔的見證都在我們的掌握內，故**硬性失敗**——量具不得
          在自己無定義的地方報告物件錯了。
        * **宣告數或站點鍵在改寫前後改變** ⇒ `derive_pairs.py` 的逐位比對前提
          不成立（`delete_unused_converted_named_styles` 會刪掉宣告）。這是操作
          的性質，如實記為無定義並回 `None`；非真空性由別的見證承擔。
        """
        for path in (cycle.source, cycle.output):
            self.assertFalse(
                styles_holder_has_character_data(path),
                f"{path.name} 的 office:styles 內有字元資料：`derive_pairs.py` 的"
                "元素序與 `declaration_site_key()` 的全子節點序不再相等，"
                "量具在此無定義——這是見證的缺陷，不是回應的缺陷",
            )
        before = self.derive_pairs.declarations(str(cycle.source))
        after = self.derive_pairs.declarations(str(cycle.output))
        if len(before) != len(after):
            return None
        out = []
        for a, b in zip(before, after):
            if (a["qname"], a["family"], a["order"]) != (b["qname"], b["family"], b["order"]):
                return None
            if a["name"] != b["name"]:
                out.append({"site": site_key(a), "oldName": a["name"], "newName": b["name"]})
        return out

    # ---- 判準 -------------------------------------------------------

    def test_見證表的鍵集等於registry宣告的笛卡兒積(self) -> None:
        """母體是 registry，不是手抄表；見證表不得比母體窄。"""
        self.assertEqual(
            sorted(WITNESSES, key=lambda item: (item[0], item[1] or "")),
            DOMAIN,
            "registry 宣告的 (production 修復操作 × styleFamily) 變了："
            "請為新的一格登錄一份見證輸入——判準的非真空性靠這張表，"
            "而它的鍵集由 registry 強制，不由起草方選",
        )
        self.assertTrue(DOMAIN, "母體不得為空")

    def test_每一個見證的commit回應都帶renamed(self) -> None:
        """`required`（commit 變體）＋host 的 response schema 驗證。

        母體形式二（registry 的笛卡兒積），逐格各有一份見證實際發出 commit。
        """
        for run in RUNS:
            with self.subTest(operation=run[0], styleFamily=run[1], options=run[2]):
                operation = self.cycles[run].operation
                self.assertEqual(operation["status"], "applied")
                self.assertIn("renamed", operation, "required 欄位必須存在")

    def test_renamed的新名集合等於artifact引入的名(self) -> None:
        """判準 1 合取項 1：**無前提**，對每一格見證成立。

        非改名操作的空序列因此是**量到的**，不是本檔手寫的斷言——手寫就要有一份
        誰是改名操作的清單，而那份清單的成員可以在不編輯它的情況下改變。
        """
        for run in RUNS:
            with self.subTest(operation=run[0], styleFamily=run[1], options=run[2]):
                cycle = self.cycles[run]
                self.assertEqual(
                    {pair["newName"] for pair in cycle.reported},
                    self.introduced_names(cycle),
                    "回應所報的 newName 集合須等於輸出 artifact 相對於輸入所引入的"
                    "具名樣式名集合——多報即無中生有，少報即漏報",
                )

    def test_renamed序列在量具有定義處等於獨立導出者(self) -> None:
        """判準 1 合取項 2：忠實於 artifact，逐項、依序。

        量化域是**全部**見證，不是手挑的改名操作。
        """
        defined = 0
        non_empty = 0
        for run in RUNS:
            with self.subTest(operation=run[0], styleFamily=run[1], options=run[2]):
                cycle = self.cycles[run]
                derived = self.oracle_domain(cycle)
                if derived is None:
                    continue
                defined += 1
                non_empty += 1 if derived else 0
                # **序列**恆等：順序敏感、重數敏感。改成 set() 比較即放行重排與重複。
                self.assertEqual(
                    cycle.reported,
                    derived,
                    "回應所報序列須逐項等於自輸入與輸出 artifact 獨立導出者",
                )
        self.assertGreaterEqual(defined, 2, "量具有定義的見證少於兩份，判準近乎空真")
        self.assertGreaterEqual(non_empty, 1, "沒有任何見證產生非空序列，判準空真")

    def test_見證序列具有排序辨別力與規模(self) -> None:
        """非真空性條件：見證序列必須能區分照引擎序與排過序。

        欄位集合自 `response.schema.json` 取（`additionalProperties: false`
        使其封閉），逐欄位斷言升冪與降冪都不等於引擎序。缺這一條，
        `sort_by(<任一欄位>)` 在見證上是恆等變換，判準對它空真通過。
        """
        witnesses = [cycle for cycle in self.cycles.values() if len(cycle.reported) >= 2]
        self.assertTrue(witnesses, "沒有任何見證的序列長度 ≥ 2")
        largest = max(witnesses, key=lambda cycle: len(cycle.reported))
        reported = largest.reported
        self.assertGreaterEqual(
            len(reported),
            WITNESS_MIN_PAIRS,
            f"最大見證只有 {len(reported)} 對——序列愈短，愈多變換在它上面是恆等；"
            f"本 gate 要求至少 {WITNESS_MIN_PAIRS} 對",
        )
        for pair in reported:
            self.assertEqual(
                tuple(sorted(pair)),
                tuple(sorted(PAIR_KEYS)),
                "元素欄位集合須等於 schema 宣告者",
            )
        for key in PAIR_KEYS:
            with self.subTest(field=key):
                self.assertNotEqual(
                    reported,
                    sorted(reported, key=lambda pair: pair[key]),
                    f"見證序列恰好是 {key} 的升冪序 ⇒ sort_by({key}) 在它上面是恆等變換",
                )
                self.assertNotEqual(
                    reported,
                    sorted(reported, key=lambda pair: pair[key], reverse=True),
                    f"見證序列恰好是 {key} 的降冪序 ⇒ 反向排序在它上面是恆等變換",
                )

    def test_site鍵是derive_pairs輸出的純函數(self) -> None:
        """判準 1 指名的轉換層，單獨釘住——此前無任何測試碰它。"""
        cycle = max(self.cycles.values(), key=lambda item: len(item.reported))
        self.assertFalse(
            styles_holder_has_character_data(cycle.source),
            "見證的 office:styles 內有字元資料 ⇒ 轉換層的兩側索引定義不同，"
            "本斷言在此無定義（同 `oracle_domain()`）",
        )
        reported = cycle.reported
        before = self.derive_pairs.declarations(str(cycle.source))
        by_name = {entry["name"]: entry for entry in before}
        self.assertTrue(reported, "本案例必須有改名對，否則以下逐項斷言為空真")
        for pair in reported:
            source = by_name[pair["oldName"]]
            self.assertEqual(
                pair["site"],
                "styles.xml|{}|{}|{}".format(
                    source["qname"], source["family"] or "", source["order"]
                ),
                "site 的三個成分須逐一對得上 derive_pairs 的 qname／family／order",
            )
            self.assertEqual(pair["site"], site_key(source))

    def test_request選項的每一個枚舉值都在非空回應上被行使(self) -> None:
        """判準 2 的第三軸：見證的**整個 request 形狀**，不只輸入文件。

        兩層斷言，第二層才是有牙的那層：

        1. 每一條軸（自 request schema 解析）的每一個值至少被發出過一次；
        2. **且至少有一次是在 `renamed` 非空的回應上**——只在恆為空序列的格上
           覆蓋各軸等於空真覆蓋，一個「非 `strict-odf` 就吐空序列」的引擎改動
           會整批通過（覆核者 `a` 之 `M7`）。
        """
        issued: dict[str, set] = {field: set() for field in REQUEST_AXES}
        non_empty: dict[str, set] = {field: set() for field in REQUEST_AXES}
        for cycle in self.cycles.values():
            for field in REQUEST_AXES:
                value = cycle.options.get(field)
                issued[field].add(value)
                if cycle.reported:
                    non_empty[field].add(value)
        for field, values in REQUEST_AXES.items():
            with self.subTest(axis=field):
                self.assertEqual(
                    issued[field], set(values),
                    f"request schema 的 {field} 軸有未被行使的值——"
                    "軸值自 schema 解析，新增一個值而見證沒跟上即在此轉紅",
                )
                self.assertEqual(
                    non_empty[field], set(values),
                    f"{field} 軸有某些值只在空序列的回應上被行使過——"
                    "那是空真覆蓋，抓不到把該欄位在特定選項下清空的改動",
                )

    def test_見證覆蓋自己所建的每一種舊名形狀與新名臂(self) -> None:
        """判準 1 的非真空性：見證必須同時含三種舊名形狀與兩支新名臂。

        缺這一條，一個
        `.filter(|s| s.old_name.starts_with("WW8Num"))` 在序列化邊界上是恆等變換
        （覆核者 `b` 之發現 1），全部判準綠燈而兩支既有引擎分支被無聲丟掉。

        **本斷言的封閉性**：形狀與臂的定義住在本檔，見證也由本檔生成，故成員
        只能經編輯本檔而增減。它與 `repair.rs` 兩個程式碼母體之間的**對應**
        是鏡像，§4.7 以量測登錄，不在此斷言。
        """
        reported = [pair for cycle in self.cycles.values() for pair in cycle.reported]
        self.assertTrue(reported, "沒有任何非空回應，本斷言將空真")
        for label, predicate in OLD_NAME_SHAPES.items():
            with self.subTest(oldNameShape=label):
                self.assertTrue(
                    any(predicate(pair["oldName"]) for pair in reported),
                    f"見證沒有任何 {label} 形狀的舊名——該分支在判準下不可見",
                )
        for label, predicate in NEW_NAME_ARMS.items():
            with self.subTest(newNameArm=label):
                self.assertTrue(
                    any(predicate(pair["newName"]) for pair in reported),
                    f"見證沒有走到 {label} 這支新名臂——該臂在判準下不可見",
                )

    def test_plan回應不帶renamed(self) -> None:
        """§2.3：commit-only。plan 側 schema 逐 byte 不動，故多帶即不合 schema。"""
        for run in RUNS:
            with self.subTest(operation=run[0], styleFamily=run[1], options=run[2]):
                self.assertNotIn(
                    "renamed",
                    self.cycles[run].plan["result"]["operations"][0],
                    "plan 側不攜帶——`applied = normalized.clone()` 使 plan 同載必然"
                    "沿用 plan 那一次執行的預測值，該次執行在雙載下無唯一指涉",
                )


# ---- T-0088-5：回應的 `renamed` 是後置條件驗過的那個值 --------------------------
#
# ADR-0088 覆核報告 `a` 第 5 項（`reviews/reports/2026-09-02-review-reports/adr-0088-a.md`）
# 於引擎後置條件**之後**、`Ok(ExecutionSuccess {` 之前插入
# `retain(|item| item["oldName"] != "WW_ISOLATING")`（M1）：工作區 508/0、host 196 OK，
# 隔離 fixture 的 commit 仍 `success` 而 `renamed` 99→98——後置條件驗的是 `applied`，
# 之後 `applied` 移入可變的 `result` 再發出，兩者之間的改寫在條件之外。
#
# 本節的見證把 ADR-0084 見證的 `WW_A1` 換成 `WW_ISOLATING`——這個名字**不在** ADR-0084
# 的任何見證裡（`test_隔離名不在ADR0084的見證裡` 釘住），故 M1 的述詞在本見證上非恆等。
# 量具與判準 1 同一支：`derive_pairs.py` 自輸入與輸出 artifact 獨立導出改名序列；
# 引擎丟掉的那一對在 artifact 裡仍被改了名，差一對即紅。名字沿用封存探針
# `probes/2026-09-01k-adr-0085-acceptance-instruments/plan1_postcondition_probe.py`。
ISOLATING_OLD_NAME = "WW_ISOLATING"
ISOLATING_REPLACED = "WW_A1"


def build_isolating_fixture(dest: pathlib.Path) -> None:
    """`build_converted_fixture` 之上，把 `WW_A1` 的宣告與引用都換成 `WW_ISOLATING`。"""
    build_converted_fixture(dest)
    replacement = dest.with_suffix(".replacement.odt")
    needle = f'"{ISOLATING_REPLACED}"'
    with zipfile.ZipFile(dest) as source:
        styles = source.read("styles.xml").decode()
        content = source.read("content.xml").decode()
        assert styles.count(needle) == 1 and content.count(needle) == 1, (
            f"{needle} 在 styles.xml／content.xml 各須恰好出現一次，替換才是隔離的"
        )
        _repack(source, replacement, {
            "styles.xml": styles.replace(needle, f'"{ISOLATING_OLD_NAME}"', 1),
            "content.xml": content.replace(needle, f'"{ISOLATING_OLD_NAME}"', 1),
        })
    replacement.replace(dest)


class IsolatingRenamePairsTests(unittest.TestCase):
    """`T-0088-5`：commit 回應的 `renamed` 逐項等於自 artifact 獨立導出者——於隔離見證上。

    與 `RepairRenamePairsTests` **分開**：那批測試的統計（軸覆蓋、形狀覆蓋、規模）都
    建在 registry 強制鍵集的 `WITNESSES`／`RUNS` 上，本見證不進那個母體。量具則共用
    同一份定義（`oracle_domain`／`introduced_names` 直接取自該類，不另抄一份）。
    """

    oracle_domain = RepairRenamePairsTests.oracle_domain
    introduced_names = RepairRenamePairsTests.introduced_names

    @classmethod
    def setUpClass(cls) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            raise unittest.SkipTest("先建置 odf-tool binary")
        cls.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-rename-isolating-")
        workspace = pathlib.Path(cls.temporary.name).resolve()
        (workspace / "output").mkdir()
        host = RustToolHost(ToolConfig.create(BINARY.resolve(), workspace, ROOT.resolve()))
        cls.derive_pairs = load_derive_pairs()
        cls.source = workspace / "isolating.odt"
        cls.output = workspace / "output" / "isolating.odt"
        build_isolating_fixture(cls.source)
        source_sha256 = hashlib.sha256(cls.source.read_bytes()).hexdigest()
        name = "rename_converted_named_styles"
        options = {"validationProfile": "strict-odf", "odfVersion": "1.4"}
        request = RepairRenamePairsTests._request
        cls.plan = host.invoke(request(
            name, None, options, cls.source.name, f"output/{cls.output.name}",
            source_sha256, "plan",
        ))
        plan_sha256 = cls.plan.response.get("result", {}).get("planSha256")
        cls.commit = host.invoke(request(
            name, None, options, cls.source.name, f"output/{cls.output.name}",
            source_sha256, "commit", plan_sha256=plan_sha256,
        ))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def cycle(self) -> Cycle:
        """plan 與 commit 都必須成功——引擎後置條件擋下的改寫（`TOOL_INTERNAL_FAILURE`）
        在此轉紅，而不是在 `setUpClass` 裡變成 error。"""
        self.assertEqual(self.plan.exit_code, 0, self.plan.response)
        self.assertEqual(self.commit.exit_code, 0, self.commit.response)
        return Cycle("rename_converted_named_styles", None, {}, self.source, self.output,
                     self.plan.response, self.commit.response)

    def test_隔離名不在ADR0084的見證裡(self) -> None:
        """本節存在的前提：M1 的述詞在 ADR-0084 的見證上是恆等變換。釘住它。"""
        declared, _ = converted_declarations()
        names = {name for name, _ in declared}
        self.assertNotIn(ISOLATING_OLD_NAME, names)
        self.assertIn(ISOLATING_REPLACED, names)

    def test_回應的renamed逐項等於自artifact獨立導出者(self) -> None:
        """`T-0088-5` 的紅案：M1 於本見證上使回應 98 對而 artifact 改了 99 對。"""
        cycle = self.cycle()
        derived = self.oracle_domain(cycle)
        self.assertIsNotNone(derived, "改名不增減宣告，量具在此必須有定義")
        self.assertGreaterEqual(
            len(derived), WITNESS_MIN_PAIRS,
            "隔離見證的規模不得低於 ADR-0084 見證的門檻",
        )
        self.assertIn(
            ISOLATING_OLD_NAME, {pair["oldName"] for pair in derived},
            "artifact 必須真的改了 WW_ISOLATING，否則 M1 的述詞在此仍是恆等變換",
        )
        # **序列**恆等：順序敏感、重數敏感（同 ADR-0084 判準 1）。
        self.assertEqual(
            cycle.reported, derived,
            "回應所報序列須逐項等於自輸入與輸出 artifact 獨立導出者——"
            "後置條件之後對 `renamed` 的任何改寫在此轉紅",
        )
        self.assertEqual(
            {pair["newName"] for pair in cycle.reported},
            self.introduced_names(cycle),
        )


class RequestOptionAxisClassificationTests(unittest.TestCase):
    """`request_option_axes()` 的分類，逐形狀量測——**不需要 host binary**。

    見證一律**合成**：欄位名取 `probe*`，於 request schema 內零出現，
    故任何通過都不可能是碰巧命中真實欄位（見證若取自真實 schema，
    白名單會長到任何真實三元組上，量到的就不是分類規則）。
    """

    @staticmethod
    def _options(properties: dict, required: tuple[str, ...] = ()) -> dict:
        return {"properties": properties, "required": list(required)}

    def test_非必填的const是二值軸(self) -> None:
        """本輪 `A` 的紅案：修正前此處為紅，該屬性靜默不在 `axes` 內。

        非必填的 `const` 其 request 形狀值空間是「在場／缺席」兩點，
        與 `enum` 分支已建模的缺席值同款；略過它等於把兩個可送形狀
        自涵蓋母體移除而不留痕跡。
        """
        axes = request_option_axes(self._options({
            "probeAudit": {"const": "suppress"},
            "probeProfile": {"enum": ["x", "y"]},
        }, required=("probeProfile",)))
        self.assertIn(
            "probeAudit", axes,
            "非必填的 const 屬性靜默離開了涵蓋母體——覆核者 `a` 之 `A-1` 的形狀",
        )
        self.assertEqual(
            axes["probeAudit"], ["suppress", None],
            "非必填 const 的兩個可送形狀（在場／缺席）必須都成為軸值",
        )

    def test_必填的const不是軸(self) -> None:
        """對照組：必填 `const` 只有一種形狀且恆被發出，收為軸即製造假覆蓋義務。"""
        axes = request_option_axes(self._options({
            "probeMode": {"const": "commit"},
            "probeProfile": {"enum": ["x"]},
        }, required=("probeMode", "probeProfile")))
        self.assertNotIn("probeMode", axes)

    def test_不可分類者仍大聲失敗(self) -> None:
        """全函式性不因本次修正而放寬：`$ref`／`allOf` 仍須是斷言失敗，不是靜默略過。"""
        for shape in ({"$ref": "#/$defs/probeAxis"}, {"allOf": [{"enum": ["l", "r"]}]}):
            with self.subTest(shape=next(iter(shape))):
                with self.assertRaises(AssertionError):
                    request_option_axes(self._options({
                        "probeUnclassifiable": shape,
                        "probeProfile": {"enum": ["x"]},
                    }, required=("probeProfile",)))


if __name__ == "__main__":
    unittest.main()
