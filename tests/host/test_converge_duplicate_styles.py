# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0032 §4：`converge_duplicate_automatic_styles` 的驗收 gate（ADR-0064 起為 v2）。

全部建立在自產 fixture 上，無 corpus 亦可完整執行。

承重案例：

- `test_收斂到canonical且定義一個都沒少`——§2.5／`Q-3`：收斂**不刪除定義**，
  故文件不會變小；那是 §2.9 第二步的工作。
- `test_投影看不見的引用使操作fail_closed`——§2.4 第 7 款。
- `test_跨family名稱碰撞使操作fail_closed`——§2.4 第 8 款。

**ADR-0051 §3.6 起，前置條件的辨識力由 `error.message` 承載，不再由
`diagnostics[].cause`**：收攏臂不再附 validation diagnostic（那則
`ODF_PACKAGE_INVALID`／`package` 對本臂為假——走到 operation 階段本身就證明
package gate 全過）。**machine-readable 的縮小是明文接受的損失**：`spec/07` §5
明定程式不得依 `message` 分支，故失去的精確範圍是「**以程式分辨**具體前置條件」，
不是「知道是哪一個」（ADR-0051 §3.7 第 1 項）。下面兩個測試因此改為斷言
逐 cause 靜態訊息，並釘住**同碼不同原因的訊息必須相異**。
- `test_收斂再刪除才真的縮小文件`——§2.9 的兩步管線（依賴 ADR-0033 的
  `text`／`paragraph` family 支援）。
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

CONVERGE = "P7-REPAIR-CONVERGE.odt"
INVISIBLE = "P7-REPAIR-INVISIBLE-REF.odt"
COLLISION = "P7-REPAIR-FAMILY-COLLISION.odt"

REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())


def production_version(name: str) -> int:
    """自 registry 取該操作的 production 版本。

    **不得寫死。** 寫死的版本在下一次升版時不會使測試變紅——它會被
    protocol 的版本閘擋成 `PROTOCOL_INVALID_REQUEST`，於是這些測試
    改成在測「舊版被拒」，而它們**宣稱**在測的東西一根都沒跑到。
    ADR-0066 落地（converge v2 → v3）時實際發生過，9 個 host 測試同時如此。
    """
    versions = [
        entry["operationVersion"]
        for entry in REGISTRY["repairOperations"]
        if entry["name"] == name and entry.get("production")
    ]
    assert len(versions) == 1, f"{name} 的 production 版本必須恰有一個：{versions}"
    return versions[0]


CONVERGE_VERSION = production_version("converge_duplicate_automatic_styles")
DELETE_VERSION = production_version("delete_unused_automatic_styles")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ConvergeDuplicateStylesTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-converge-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage(self, fixture: str, name: str = "doc.odt") -> str:
        shutil.copyfile(FIXTURES / fixture, self.workspace / name)
        return sha256((self.workspace / name).read_bytes())

    def request(
        self,
        source_sha256: str,
        mode: str,
        operation: str = "converge_duplicate_automatic_styles",
        operation_version: int = CONVERGE_VERSION,
        style_family: str = "paragraph",
        source: str = "doc.odt",
        output: str = "output/fixed.odt",
        plan_sha256: str | None = None,
    ) -> dict:
        value = {
            "protocolVersion": 1,
            "requestId": f"converge-{mode}",
            "action": "repair",
            "source": source,
            "expectedSourceSha256": source_sha256,
            "output": output,
            "operations": [
                {
                    "name": operation,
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

    def commit(self, fixture: str, **kwargs):
        source_sha256 = self.stage(fixture, kwargs.get("source", "doc.odt"))
        plan = self.host.invoke(self.request(source_sha256, "plan", **kwargs))
        self.assertEqual(plan.exit_code, 0, plan.response)
        return plan, self.host.invoke(
            self.request(
                source_sha256,
                "commit",
                plan_sha256=plan.response["result"]["planSha256"],
                **kwargs,
            )
        )

    def content_of(self, relative: str) -> str:
        with zipfile.ZipFile(self.workspace / relative) as archive:
            return archive.read("content.xml").decode()

    def test_收斂到canonical且定義一個都沒少(self) -> None:
        plan, commit = self.commit(CONVERGE)
        operation = plan.response["result"]["operations"][0]
        self.assertEqual(
            operation["metric"]["name"], "nonCanonicalDuplicateStyleReferences"
        )
        # CONV-B 一個使用者、CONV-C 兩個 → 指向非 canonical 的引用共 3 處。
        self.assertEqual(operation["metric"]["before"], 3)
        self.assertEqual(operation["metric"]["after"], 0)

        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["result"]["rewrittenParts"], ["content.xml"])
        content = self.content_of("output/fixed.odt")
        self.assertEqual(content.count('text:style-name="CONV-A"'), 4)
        self.assertNotIn('text:style-name="CONV-B"', content)
        self.assertNotIn('text:style-name="CONV-C"', content)
        for name in ("CONV-A", "CONV-B", "CONV-C"):
            self.assertIn(
                f'style:name="{name}"', content, "Q-3：收斂不得刪除任何定義"
            )

    def test_投影看不見的引用使操作fail_closed(self) -> None:
        source_sha256 = self.stage(INVISIBLE)
        plan = self.host.invoke(self.request(source_sha256, "plan"))
        self.assertNotEqual(plan.exit_code, 0)
        self.assertEqual(
            plan.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED"
        )
        # ADR-0051 §3.2：辨識力改由逐 cause 靜態訊息承載。
        self.assertEqual(
            plan.response["error"]["message"],
            "The source uses an automatic style name in an attribute"
            " the repair cannot verify",
        )
        # ADR-0051 §3.1：本臂不得再附假診斷。
        self.assertEqual(plan.response.get("diagnostics", []), [])

    def test_跨family名稱碰撞使操作fail_closed(self) -> None:
        source_sha256 = self.stage(COLLISION)
        plan = self.host.invoke(self.request(source_sha256, "plan"))
        self.assertNotEqual(plan.exit_code, 0)
        self.assertEqual(
            plan.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED"
        )
        self.assertEqual(
            plan.response["error"]["message"],
            "The source reuses one automatic style name across style families",
        )
        self.assertEqual(plan.response.get("diagnostics", []), [])

    def test_同碼不同原因的訊息必須相異(self) -> None:
        """ADR-0051 §5.1 第 6 項：`REPAIR_PRECONDITION_UNSUPPORTED` 是共用碼，
        辨識力全在 `message` 上——兩個原因給同一句話等於什麼都沒說。"""
        messages = set()
        for fixture in (INVISIBLE, COLLISION):
            source_sha256 = self.stage(fixture)
            plan = self.host.invoke(self.request(source_sha256, "plan"))
            self.assertEqual(
                plan.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED"
            )
            messages.add(plan.response["error"]["message"])
        self.assertEqual(len(messages), 2, f"訊息未區分：{messages}")

    def test_收斂再刪除才真的縮小文件(self) -> None:
        """§2.9：收斂本身不縮小；接上 delete 才縮小。"""
        original = (FIXTURES / CONVERGE).stat().st_size
        _, commit = self.commit(CONVERGE)
        self.assertEqual(commit.exit_code, 0, commit.response)
        converged_bytes = commit.response["result"]["output"]["bytes"]

        shutil.copyfile(self.workspace / "output/fixed.odt", self.workspace / "step2.odt")
        step2_sha256 = sha256((self.workspace / "step2.odt").read_bytes())
        delete_kwargs = {
            "operation": "delete_unused_automatic_styles",
            "operation_version": DELETE_VERSION,
            "source": "step2.odt",
            "output": "output/final.odt",
        }
        plan = self.host.invoke(self.request(step2_sha256, "plan", **delete_kwargs))
        self.assertEqual(plan.exit_code, 0, plan.response)
        # 收斂製造出兩個孤兒（CONV-B／CONV-C）。
        self.assertEqual(plan.response["result"]["operations"][0]["metric"]["before"], 2)
        final = self.host.invoke(
            self.request(
                step2_sha256,
                "commit",
                plan_sha256=plan.response["result"]["planSha256"],
                **delete_kwargs,
            )
        )
        self.assertEqual(final.exit_code, 0, final.response)
        final_bytes = final.response["result"]["output"]["bytes"]
        self.assertLess(final_bytes, converged_bytes, "第二步之後才變小")
        self.assertLess(final_bytes, original)
        content = self.content_of("output/final.odt")
        self.assertIn('style:name="CONV-A"', content)
        self.assertNotIn('style:name="CONV-B"', content)
        self.assertNotIn('style:name="CONV-C"', content)

    def test_圍欄外的family被拒(self) -> None:
        # ADR-0097 §2.1：`table-cell` 自 v12 起在圍欄內；圍欄外之見證改取
        # `table-row`（已投影、未受理，ADR-0091 §2.12）與 `graphic`。
        source_sha256 = self.stage(CONVERGE)
        for family in ("table-row", "graphic"):
            with self.subTest(family=family):
                with self.assertRaises(ProtocolError):
                    self.host.invoke(
                        self.request(source_sha256, "plan", style_family=family)
                    )

    def test_apply不接受修復操作(self) -> None:
        """ADR-0029 §2.6 分區：converge 是 repair 詞彙，`apply` 不得接受。"""
        source_sha256 = self.stage(CONVERGE)
        request = self.request(source_sha256, "plan")
        request["action"] = "apply"
        with self.assertRaises(ProtocolError):
            self.host.invoke(request)

    def test_registry與capabilities列出converge(self) -> None:
        registry = REGISTRY
        names = {
            entry["name"]
            for entry in registry["repairOperations"]
            if entry.get("production")
        }
        self.assertIn("converge_duplicate_automatic_styles", names)
        for section in ("productionOperations", "supersededOperations", "testOperations"):
            others = {entry["name"] for entry in registry[section]}
            self.assertNotIn("converge_duplicate_automatic_styles", others)

        digest = self.stage(CONVERGE)
        result = self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "cap",
                "action": "inspect",
                "source": "doc.odt",
                "expectedSourceSha256": digest,
                "options": {},
            }
        )
        self.assertEqual(result.exit_code, 0, result.response)
        repairs = {
            item["name"]
            for item in result.response["result"]["capabilities"]["repairOperations"]
        }
        self.assertIn("converge_duplicate_automatic_styles", repairs)

    def test_superseded的舊版一律被拒(self) -> None:
        """ADR-0064 §3.4／ADR-0066 §3.4：升版後**每一個**舊版都由 protocol 拒絕。

        比照 ADR-0033 §2.1.1 對 `delete_unused_automatic_styles` v1 的處置。
        量詞取 registry 的實際內容，不寫死版本號。
        """
        digest = self.stage(CONVERGE)
        superseded = [
            entry["operationVersion"]
            for entry in REGISTRY["repairOperations"]
            if entry["name"] == "converge_duplicate_automatic_styles"
            and not entry.get("production")
        ]
        self.assertTrue(superseded, "至少要有一個被 superseded 的版本")
        for version in superseded:
            with self.subTest(version=version), self.assertRaises(ProtocolError):
                self.host.invoke(
                    self.request(digest, "plan", operation_version=version)
                )

    def test_registry同時記錄production版與全部被superseded版(self) -> None:
        entries = [
            entry
            for entry in REGISTRY["repairOperations"]
            if entry["name"] == "converge_duplicate_automatic_styles"
        ]
        versions = {entry["operationVersion"]: entry for entry in entries}
        current = CONVERGE_VERSION
        # ADR-0032 v1 → ADR-0064 v2 → ADR-0066 v3 → ADR-0068 v4：版本號連續、無缺口。
        self.assertEqual(set(versions), set(range(1, current + 1)))
        self.assertTrue(versions[current]["production"])
        for version in range(1, current):
            self.assertFalse(versions[version]["production"], version)
            self.assertEqual(versions[version]["supersededBy"], version + 1, version)
            # metric 名不改——舊版被拒後無兩義並存（ADR-0064 §3.4）。
            self.assertEqual(
                versions[version]["metricName"], versions[current]["metricName"]
            )
        # ADR-0029 §2.6 `R-6`：repairOperations 的名稱不得出現在其餘三區段。
        for section in ("productionOperations", "supersededOperations", "testOperations"):
            names = {entry["name"] for entry in REGISTRY[section]}
            self.assertNotIn("converge_duplicate_automatic_styles", names)


if __name__ == "__main__":
    unittest.main()
