# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0033 §4：`delete_unused_automatic_styles` v2 的 family 圍欄驗收 gate。

全部建立在自產 fixture 上，無 corpus 亦可完整執行。

三個承重案例：

- `test_text_family孤兒被刪且他family不受波及`——gate 2。
- `test_圍欄外的family被拒`——gate 4：`table-row` 等值不得被接受。
- `test_superseded的v1被拒`——ADR-0033 §2.1.1：v1 已 superseded，
  protocol 必須拒絕（比照 `replace_text_frame_text` v1 的既有前例）。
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
from odf_rs_lab.protocol import ProtocolError

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
FIXTURES = ROOT / "fixtures/p7/repair"

TEXT_ORPHANS = "P7-REPAIR-TEXT-ORPHANS.odt"

REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())
# delete 的 production 版本自 registry 取，**不寫死**——寫死的版本在升版後
# 會被 protocol 的版本閘擋成 `PROTOCOL_INVALID_REQUEST`，於是本檔的 family
# 圍欄測試改成在測「舊版被拒」，而它們**宣稱**在測的東西一根都沒跑到
# （converge 側已有同一則註記；delete 側於 ADR-0070 落地 v2 → v3 時同樣發生）。
DELETE_VERSION = next(
    entry["operationVersion"]
    for entry in REGISTRY["repairOperations"]
    if entry["name"] == "delete_unused_automatic_styles" and entry.get("production")
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class DeleteTextFamilyTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-delete-text-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )
        shutil.copyfile(FIXTURES / TEXT_ORPHANS, self.workspace / "doc.odt")
        self.source_sha256 = sha256((self.workspace / "doc.odt").read_bytes())

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def request(
        self,
        mode: str,
        style_family: str = "text",
        operation_version: int = DELETE_VERSION,
        plan_sha256: str | None = None,
    ) -> dict:
        value = {
            "protocolVersion": 1,
            "requestId": f"delete-text-{mode}",
            "action": "repair",
            "source": "doc.odt",
            "expectedSourceSha256": self.source_sha256,
            "output": "output/fixed.odt",
            "operations": [
                {
                    "name": "delete_unused_automatic_styles",
                    "operationVersion": operation_version,
                    "target": {
                        "documentFamily": "text",
                        "scope": "document",
                        "styleFamily": style_family,
                    },
                    "arguments": {},
                }
            ],
            "options": {"validationProfile": "strict-odf", "mode": mode},
        }
        if plan_sha256 is not None:
            value["expectedPlanSha256"] = plan_sha256
        return value

    def test_text_family孤兒被刪且他family不受波及(self) -> None:
        plan = self.host.invoke(self.request("plan"))
        self.assertEqual(plan.exit_code, 0, plan.response)
        operation = plan.response["result"]["operations"][0]
        self.assertEqual(operation["metric"]["name"], "unreferencedAutomaticStyles")
        self.assertEqual(operation["metric"]["before"], 5)
        self.assertEqual(operation["metric"]["after"], 0)

        commit = self.host.invoke(
            self.request("commit", plan_sha256=plan.response["result"]["planSha256"])
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["result"]["rewrittenParts"], ["content.xml"])

        with zipfile.ZipFile(self.workspace / "output/fixed.odt") as archive:
            content = archive.read("content.xml").decode()
        self.assertNotIn("TORPHAN", content, "text family 孤兒必須被刪除")
        self.assertIn('style:name="TKEEP"', content, "被 text:span 引用者必須保留")
        self.assertIn(
            'style:name="PKEEP"', content, "paragraph family 不在本次 target，不得被波及"
        )

    def test_paragraph視角看不到text孤兒(self) -> None:
        """family 確實限縮候選集合：同一份文件以 paragraph 為 target 時無病灶。"""
        plan = self.host.invoke(self.request("plan", style_family="paragraph"))
        self.assertNotEqual(plan.exit_code, 0)
        self.assertEqual(plan.response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED")

    def test_圍欄外的family被拒(self) -> None:
        """ADR-0098 §2.1：`table-row` 等仍在受理圍欄外，schema 層即擋。"""
        for family in ("table-row", "table-column", "table", "graphic"):
            with self.subTest(family=family):
                with self.assertRaises(ProtocolError):
                    self.host.invoke(self.request("plan", style_family=family))

    def test_superseded的v1被拒(self) -> None:
        with self.assertRaises(ProtocolError):
            self.host.invoke(self.request("plan", operation_version=1))

    def test_registry同時記錄production版與全部被superseded版(self) -> None:
        entries = [
            entry
            for entry in REGISTRY["repairOperations"]
            if entry["name"] == "delete_unused_automatic_styles"
        ]
        versions = {entry["operationVersion"]: entry for entry in entries}
        current = DELETE_VERSION
        # ADR-0030 v1 → ADR-0033 v2 → ADR-0070 v3：版本號連續、無缺口。
        self.assertEqual(set(versions), set(range(1, current + 1)))
        self.assertTrue(versions[current]["production"])
        for version in range(1, current):
            self.assertFalse(versions[version]["production"], version)
            self.assertEqual(versions[version]["supersededBy"], version + 1, version)
        self.assertEqual(
            versions[current]["styleFamily"], ["paragraph", "text", "table-cell"]
        )
        # ADR-0029 §2.6 `R-6`：repairOperations 的名稱不得出現在其餘三區段。
        for section in ("productionOperations", "supersededOperations", "testOperations"):
            names = {entry["name"] for entry in REGISTRY[section]}
            self.assertNotIn("delete_unused_automatic_styles", names)


if __name__ == "__main__":
    unittest.main()
