# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0030 §4：`delete_unused_automatic_styles` 的驗收 gate。

全部建立在**自產** fixture（`fixtures/p7/repair/`）上，故無 corpus 亦可完整
執行——ADR-0030 §4 第 4 項要求如此，因為真實文件 corpus 依 ADR-0028 §2.2
可 skip 且明文不是回歸 gate。

`test_清單型引用屬性保護樣式不被刪` 是 §2.2.1 的永久回歸案例：
第二審 `R-1` 指出整值比對會漏 `text:class-names`，實測 723 個被天真掃描判為
未使用的樣式中有 10 個其實被引用。

**ADR-0051 §3.6 起，fail-closed 的具體原因由 `error.message` 承載，不再由
`diagnostics[].cause`**：收攏臂不再附 validation diagnostic（`ODF_PACKAGE_INVALID`／
`package` 對本臂為假）。**machine-readable 的縮小是明文接受的損失**——`spec/07` §5
明定程式不得依 `message` 分支，故失去的是「**以程式分辨**」，不是「知道是哪一個」
（ADR-0051 §3.7 第 1 項）。`test_條件樣式與automatic鏈皆fail_closed` 因此改為
斷言逐 cause 靜態訊息，並保留「兩個原因的訊息必須相異」這個承重性質。
"""
import hashlib
import json
import os
import pathlib
import shutil
import tempfile
import unittest
import zipfile

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
FIXTURES = ROOT / "fixtures/p7/repair"

NS_OFFICE = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
NS_STYLE = "urn:oasis:names:tc:opendocument:xmlns:style:1.0"

# delete 的 production 版本自 registry 取，**不寫死**——寫死的版本在升版後
# 會被 protocol 的版本閘擋成 `PROTOCOL_INVALID_REQUEST`，於是本檔的測試改成
# 在測「舊版被拒」，而它們**宣稱**在測的東西一根都沒跑到
# （converge 側已有同一則註記；delete 側於 ADR-0070 落地 v2 → v3 時同樣發生）。
DELETE_VERSION = next(
    entry["operationVersion"]
    for entry in json.loads(
        (ROOT / "schemas/operations/registry.json").read_text()
    )["repairOperations"]
    if entry["name"] == "delete_unused_automatic_styles" and entry.get("production")
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def paragraph_automatic_styles(path: pathlib.Path) -> set[str]:
    """獨立 oracle：以 ElementTree 直讀，與 Rust + xot 無共用程式碼。"""
    import xml.etree.ElementTree as ET

    with zipfile.ZipFile(path) as archive:
        root = ET.fromstring(archive.read("content.xml"))
    automatic = next(root.iter(f"{{{NS_OFFICE}}}automatic-styles"))
    return {
        child.get(f"{{{NS_STYLE}}}name")
        for child in automatic
        if child.tag == f"{{{NS_STYLE}}}style"
        and child.get(f"{{{NS_STYLE}}}family") == "paragraph"
    }


def unreferenced_oracle(path: pathlib.Path) -> set[str]:
    """ADR-0030 §2.6 的差分 oracle：§2.2 保守掃描的 Python 獨立實作。"""
    import xml.etree.ElementTree as ET

    with zipfile.ZipFile(path) as archive:
        root = ET.fromstring(archive.read("content.xml"))
    referenced: set[str] = set()
    for element in root.iter():
        is_style = element.tag == f"{{{NS_STYLE}}}style"
        for attribute, value in element.attrib.items():
            if is_style and attribute == f"{{{NS_STYLE}}}name":
                continue
            referenced.update(value.split())
    return {name for name in paragraph_automatic_styles(path) if name not in referenced}


class DeleteUnusedStylesTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-delete-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage(self, fixture: str) -> str:
        shutil.copyfile(FIXTURES / fixture, self.workspace / "doc.odt")
        return sha256((self.workspace / "doc.odt").read_bytes())

    def request(self, source_sha256: str, mode: str, plan_sha256: str | None = None) -> dict:
        request = {
            "protocolVersion": 1,
            "requestId": f"delete-{mode}",
            "action": "repair",
            "source": "doc.odt",
            "expectedSourceSha256": source_sha256,
            "output": "output/fixed.odt",
            "operations": [
                {
                    "name": "delete_unused_automatic_styles",
                    "operationVersion": DELETE_VERSION,
                    "target": {
                        "documentFamily": "text",
                        "scope": "document",
                        "styleFamily": "paragraph",
                    },
                    "arguments": {},
                }
            ],
            "options": {"validationProfile": "strict-odf", "mode": mode},
        }
        if plan_sha256 is not None:
            request["expectedPlanSha256"] = plan_sha256
        return request

    def plan_then_commit(self, fixture: str):
        source_sha256 = self.stage(fixture)
        plan = self.host.invoke(self.request(source_sha256, "plan"))
        if plan.exit_code != 0:
            return plan, None
        commit = self.host.invoke(
            self.request(source_sha256, "commit", plan.response["result"]["planSha256"])
        )
        return plan, commit

    # ---- §4 gate 5：獨立 oracle 差分 ----

    def test_度量與獨立oracle一致(self) -> None:
        for fixture in ("P7-REPAIR-ORPHANS.odt", "P7-REPAIR-CLASS-NAMES.odt"):
            with self.subTest(fixture=fixture):
                source_sha256 = self.stage(fixture)
                plan = self.host.invoke(self.request(source_sha256, "plan"))
                self.assertEqual(plan.exit_code, 0, plan.response)
                measured = plan.response["result"]["operations"][0]["metric"]["before"]
                expected = unreferenced_oracle(FIXTURES / fixture)
                self.assertEqual(
                    measured, len(expected), f"Rust 度量與 Python oracle 不一致：{sorted(expected)}"
                )

    # ---- §2.2.1：`R-1` 的永久回歸案例 ----

    def test_清單型引用屬性保護樣式不被刪(self) -> None:
        _, commit = self.plan_then_commit("P7-REPAIR-CLASS-NAMES.odt")
        self.assertEqual(commit.exit_code, 0, commit.response)
        retained = paragraph_automatic_styles(self.workspace / "output/fixed.odt")
        self.assertIn("CLASSREF", retained, "被 text:class-names 引用者不得被刪")
        self.assertNotIn("ORPHAN0", retained, "真正未引用者應被刪")

    # ---- §4 gate 2 的正向路徑與 §2.5 後置條件 ----

    def test_刪除未引用樣式且計算樣式零變化(self) -> None:
        source_sha256 = self.stage("P7-REPAIR-ORPHANS.odt")
        before_projection = self.projection(source_sha256)

        plan = self.host.invoke(self.request(source_sha256, "plan"))
        self.assertEqual(plan.response["result"]["operations"][0]["metric"]["before"], 12)
        commit = self.host.invoke(
            self.request(source_sha256, "commit", plan.response["result"]["planSha256"])
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["result"]["rewrittenParts"], ["content.xml"])

        retained = paragraph_automatic_styles(self.workspace / "output/fixed.odt")
        self.assertFalse({f"ORPHAN{index}" for index in range(12)} & retained)

        # P-2 的外部再確認：輸出投影的節點與輸入完全相同
        output_sha256 = sha256((self.workspace / "output/fixed.odt").read_bytes())
        shutil.copyfile(self.workspace / "output/fixed.odt", self.workspace / "after.odt")
        after_projection = self.projection(output_sha256, source="after.odt")
        self.assertEqual(before_projection["nodes"], after_projection["nodes"])

    def projection(self, source_sha256: str, source: str = "doc.odt") -> dict:
        result = self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "proj",
                "action": "project",
                "source": source,
                "expectedSourceSha256": source_sha256,
                "options": {},
            }
        )
        self.assertEqual(result.exit_code, 0, result.response)
        return result.response["result"]

    def test_來源未被改動且未宣告的part逐byte保留(self) -> None:
        source_sha256 = self.stage("P7-REPAIR-ORPHANS.odt")
        before = {}
        with zipfile.ZipFile(self.workspace / "doc.odt") as archive:
            for info in archive.infolist():
                before[info.filename] = sha256(archive.read(info.filename))

        plan = self.host.invoke(self.request(source_sha256, "plan"))
        self.host.invoke(
            self.request(source_sha256, "commit", plan.response["result"]["planSha256"])
        )
        self.assertEqual(sha256((self.workspace / "doc.odt").read_bytes()), source_sha256)

        with zipfile.ZipFile(self.workspace / "output/fixed.odt") as archive:
            for info in archive.infolist():
                digest = sha256(archive.read(info.filename))
                if info.filename == "content.xml":
                    self.assertNotEqual(digest, before[info.filename])
                else:
                    self.assertEqual(digest, before.get(info.filename), info.filename)

    # ---- §4 gate 3：fail closed ----

    def test_條件樣式與automatic鏈皆fail_closed(self) -> None:
        cases = {
            "P7-REPAIR-STYLE-MAP.odt": (
                "The source contains a conditional style map"
                " the repair cannot analyse statically"
            ),
            "P7-REPAIR-AUTO-CHAIN.odt": (
                "The source contains a style whose parent style name"
                " matches an automatic style"
            ),
        }
        messages = set()
        for fixture, message in cases.items():
            with self.subTest(fixture=fixture):
                source_sha256 = self.stage(fixture)
                plan = self.host.invoke(self.request(source_sha256, "plan"))
                # 於 plan 階段即攔下（`R-8`）
                self.assertEqual(plan.exit_code, 5, plan.response)
                self.assertEqual(
                    plan.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED"
                )
                # ADR-0051 §3.2：具體原因必須帶出，不得摺疊為單一泛句。
                self.assertEqual(plan.response["error"]["message"], message)
                # ADR-0051 §3.1：本臂不得再附假診斷。
                self.assertEqual(plan.response.get("diagnostics", []), [])
                self.assertFalse((self.workspace / "output/fixed.odt").exists())
                messages.add(plan.response["error"]["message"])
        # ADR-0051 §5.1 第 6 項：同碼不同原因的訊息必須相異。
        self.assertEqual(len(messages), 2, f"訊息未區分：{messages}")

    def test_無未引用樣式時以終止訊號拒絕(self) -> None:
        source_sha256 = self.stage("P7-REPAIR-AUTO-CHAIN.odt")
        # 該 fixture 先被 fail closed 擋下；改用已修復過的輸出驗證冪等性
        source_sha256 = self.stage("P7-REPAIR-ORPHANS.odt")
        plan = self.host.invoke(self.request(source_sha256, "plan"))
        self.host.invoke(
            self.request(source_sha256, "commit", plan.response["result"]["planSha256"])
        )
        repaired = (self.workspace / "output/fixed.odt").read_bytes()
        (self.workspace / "doc.odt").write_bytes(repaired)
        again = self.host.invoke(self.request(sha256(repaired), "plan"))
        self.assertEqual(again.exit_code, 5, again.response)
        self.assertEqual(again.response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED")

    # ---- §2.6 分區 ----

    def test_操作出現在capabilities的repair區(self) -> None:
        source_sha256 = self.stage("P7-REPAIR-ORPHANS.odt")
        result = self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "cap",
                "action": "inspect",
                "source": "doc.odt",
                "expectedSourceSha256": source_sha256,
                "options": {},
            }
        )
        capabilities = result.response["result"]["capabilities"]
        repairs = {item["name"] for item in capabilities["repairOperations"]}
        self.assertIn("delete_unused_automatic_styles", repairs)
        production = {item["name"] for item in capabilities["operations"]}
        self.assertFalse(production & repairs)


if __name__ == "__main__":
    unittest.main()
