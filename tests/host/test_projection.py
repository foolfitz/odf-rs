# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0023 §3：`project` 的 host 測試。

重點是第 3 項 gate——**生產者→消費者端到端**：投影產生的位址與樣式名必須
可直接餵給 `set_style_properties` 並成功 commit，竄改任一者則被 precondition
擋下。這是本 ADR 存在的理由（ADR-0020 §2.1 要求「模型只能從投影選取」，
在投影 graduation 前 production 面無從履行）。
"""
import hashlib
import io
import os
import pathlib
import re
import shutil
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
P7_CORPUS = ROOT / "fixtures/p7/corpus"
P5_CORPUS = ROOT / "fixtures/phase5/corpus"
PROJECTION_FIXTURES = ROOT / "fixtures/p7/projection"

NS_STYLE = "urn:oasis:names:tc:opendocument:xmlns:style:1.0"
NS_TEXT = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
NS_FO = "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"

# request schema 的 paragraphPath 與 stylePropertyKey（ADR-0023 §2.3.2 重用之）
ADDRESS_PATTERN = re.compile(r"^[0-9]{1,4}(/[0-9]{1,4}){0,15}$")
PROPERTY_KEY_PATTERN = re.compile(
    r"^style:[a-z-]+-properties/[a-z][a-z0-9]*:[a-zA-Z][a-zA-Z0-9-]*$"
)
SEMANTIC_NAME_PATTERN = re.compile("^[^\\x00-\\x1f\\x7f/:@*\\[\\]<>\"'\\\\]+$")

FIXTURES = (
    "P7-ODT-AUTOMATIC.odt",
    "P7-ODT-CONVERTED-LIKE.odt",
    "P7-ODT-STYLE-CHAIN.odt",
)


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ProjectionProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-projection-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage(self, source: pathlib.Path) -> str:
        shutil.copyfile(source, self.workspace / source.name)
        return sha256(self.workspace / source.name)

    def project_request(
        self, fixture: str, source_sha256: str, request_id: str, offset: int | None = None
    ) -> dict:
        options: dict = {} if offset is None else {"offset": offset}
        return {
            "protocolVersion": 1,
            "requestId": request_id,
            "action": "project",
            "source": fixture,
            "expectedSourceSha256": source_sha256,
            "options": options,
        }

    def project(self, fixture: str, request_id: str = "projection-1") -> dict:
        source_sha256 = self.stage(P7_CORPUS / fixture)
        result = self.host.invoke(self.project_request(fixture, source_sha256, request_id))
        self.assertEqual(result.exit_code, 0, result.response)
        self.assertEqual(result.response["status"], "success")
        self.assertEqual(result.response["action"], "project")
        return result.response

    def test_投影對相同輸入為決定性(self) -> None:
        for fixture in FIXTURES:
            with self.subTest(fixture=fixture):
                first = self.project(fixture, "projection-a")
                second = self.project(fixture, "projection-b")
                self.assertEqual(first["result"], second["result"])
                # source 指紋一致代表位址繫結的那份 bytes 未變（ADR-0023 §2.4）
                self.assertEqual(first["source"]["sha256"], second["source"]["sha256"])

    def test_投影形狀符合契約且不寫入任何檔案(self) -> None:
        before = sorted(path.name for path in self.workspace.iterdir())
        response = self.project("P7-ODT-CONVERTED-LIKE.odt")
        result = response["result"]
        self.assertEqual(result["kind"], "project")
        self.assertEqual(result["documentFamily"], "text")
        # ADR-0025：nodeCount 為文件總數，本窗格數量由 window 表達。
        self.assertEqual(result["window"]["offset"], 0)
        self.assertEqual(result["window"]["returnedNodeCount"], len(result["nodes"]))
        self.assertIsNone(result["window"]["nextOffset"], "小文件應單一窗格取完")
        self.assertEqual(result["stats"]["nodeCount"], len(result["nodes"]))
        self.assertGreater(result["stats"]["projectionBytes"], 0)
        # 唯讀：workspace 只多了被 stage 的來源檔，沒有輸出或殘留
        after = sorted(path.name for path in self.workspace.iterdir())
        self.assertEqual(after, sorted(before + ["P7-ODT-CONVERTED-LIKE.odt"]))
        self.assertEqual(
            [name for name in after if name.startswith(".")], [], "不得留下 staging 殘留"
        )

    def test_位址與樣式名與屬性key皆為消費端可接受的形態(self) -> None:
        """ADR-0023 §2.3.2 的型別保證，於 host 側再確認一次。"""
        for fixture in FIXTURES:
            with self.subTest(fixture=fixture):
                result = self.project(fixture)["result"]
                for node in result["nodes"]:
                    self.assertRegex(node["address"], ADDRESS_PATTERN)
                    if node["styleName"] is not None:
                        self.assertRegex(node["styleName"], SEMANTIC_NAME_PATTERN)
                    keys = [item["propertyKey"] for item in node["computedProperties"]]
                    for key in keys:
                        self.assertRegex(key, PROPERTY_KEY_PATTERN)
                    self.assertEqual(keys, sorted(keys), "屬性須依 key 字典序")
                    if node["kind"] in ("frame", "table"):
                        self.assertIsNone(node["styleName"])
                        self.assertEqual(node["computedProperties"], [])

    def first_paragraph_node(self, result: dict) -> dict:
        for node in result["nodes"]:
            if node["kind"] == "paragraph" and node["styleName"] is not None:
                return node
        self.fail("投影未含帶樣式的段落節點")

    def set_style_request(
        self,
        fixture: str,
        source_sha256: str,
        address: str,
        expected_style_name: str,
        mode: str,
        plan_sha256: str | None = None,
    ) -> dict:
        request = {
            "protocolVersion": 1,
            "requestId": f"projection-consume-{mode}",
            "action": "apply",
            "source": fixture,
            "expectedSourceSha256": source_sha256,
            "output": "output/result.odt",
            "operations": [
                {
                    "name": "set_style_properties",
                    "operationVersion": 7,
                    "target": {
                        "documentFamily": "text",
                        "anchorType": "paragraph-path",
                        "anchor": address,
                    },
                    "arguments": {
                        "propertyKey": "style:paragraph-properties/fo:text-align",
                        "propertyValue": "center",
                    },
                    "preconditions": {"expectedStyleName": expected_style_name},
                }
            ],
            "options": {
                "validationProfile": "strict-odf",
                "odfVersion": "1.4",
                "mode": mode,
            },
        }
        if plan_sha256 is not None:
            request["expectedPlanSha256"] = plan_sha256
        return request

    def test_投影產生的位址可直接餵給樣式操作並成功commit(self) -> None:
        """ADR-0023 §3 gate 3：生產者→消費者端到端。"""
        fixture = "P7-ODT-STYLE-CHAIN.odt"
        source_sha256 = self.stage(P7_CORPUS / fixture)
        projection = self.host.invoke(
            self.project_request(fixture, source_sha256, "projection-consume")
        )
        self.assertEqual(projection.exit_code, 0, projection.response)
        node = self.first_paragraph_node(projection.response["result"])
        address = node["address"]
        style_name = node["styleName"]

        plan = self.host.invoke(
            self.set_style_request(fixture, source_sha256, address, style_name, "plan")
        )
        self.assertEqual(plan.exit_code, 0, plan.response)
        commit = self.host.invoke(
            self.set_style_request(
                fixture,
                source_sha256,
                address,
                style_name,
                "commit",
                plan.response["result"]["planSha256"],
            )
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["result"]["kind"], "apply")

        # 目標節點確實取得意圖變更，且來源未被改動。
        output = self.workspace / "output/result.odt"
        with zipfile.ZipFile(output) as archive:
            content = ET.parse(io.BytesIO(archive.read("content.xml"))).getroot()
        applied = [
            child.get(f"{{{NS_FO}}}text-align")
            for style in content.iter(f"{{{NS_STYLE}}}style")
            for child in style
            if child.tag == f"{{{NS_STYLE}}}paragraph-properties"
        ]
        self.assertIn("center", applied)
        self.assertEqual(sha256(self.workspace / fixture), source_sha256)

    def test_竄改投影取得的樣式名會被precondition擋下(self) -> None:
        fixture = "P7-ODT-STYLE-CHAIN.odt"
        source_sha256 = self.stage(P7_CORPUS / fixture)
        projection = self.host.invoke(
            self.project_request(fixture, source_sha256, "projection-tamper")
        )
        node = self.first_paragraph_node(projection.response["result"])

        tampered = self.host.invoke(
            self.set_style_request(
                fixture, source_sha256, node["address"], "NotTheProjectedStyle", "plan"
            )
        )
        self.assertNotEqual(tampered.exit_code, 0, tampered.response)
        self.assertFalse((self.workspace / "output/result.odt").exists())

    def test_竄改投影取得的位址會被拒絕(self) -> None:
        fixture = "P7-ODT-STYLE-CHAIN.odt"
        source_sha256 = self.stage(P7_CORPUS / fixture)
        projection = self.host.invoke(
            self.project_request(fixture, source_sha256, "projection-address")
        )
        node = self.first_paragraph_node(projection.response["result"])

        tampered = self.host.invoke(
            self.set_style_request(
                fixture, source_sha256, "9999", node["styleName"], "plan"
            )
        )
        self.assertNotEqual(tampered.exit_code, 0, tampered.response)
        self.assertFalse((self.workspace / "output/result.odt").exists())

    def test_非text_family文件被fail_closed拒絕(self) -> None:
        for fixture in ("P5-ODS-MIN.ods", "P5-ODP-MIN.odp"):
            with self.subTest(fixture=fixture):
                source_sha256 = self.stage(P5_CORPUS / fixture)
                result = self.host.invoke(
                    self.project_request(fixture, source_sha256, "projection-family")
                )
                self.assertNotEqual(result.exit_code, 0, result.response)
                self.assertEqual(result.response["status"], "error")

    def collect_windows(self, fixture: str, source_sha256: str) -> list[dict]:
        """ADR-0025：迴圈取窗格直到 nextOffset 為 null。"""
        nodes: list[dict] = []
        offset = 0
        seen_offsets = []
        while True:
            result = self.host.invoke(
                self.project_request(fixture, source_sha256, "projection-window", offset)
            )
            self.assertEqual(result.exit_code, 0, result.response)
            projection = result.response["result"]
            window = projection["window"]
            self.assertEqual(window["offset"], offset)
            self.assertEqual(window["returnedNodeCount"], len(projection["nodes"]))
            seen_offsets.append(offset)
            nodes.extend(projection["nodes"])
            if window["nextOffset"] is None:
                self.assertEqual(len(nodes), projection["stats"]["nodeCount"])
                return nodes
            self.assertGreater(window["nextOffset"], offset, "nextOffset 必須前進")
            offset = window["nextOffset"]
            self.assertLess(len(seen_offsets), 200, "窗格未收斂")

    def test_跨窗格串接等於單次完整投影(self) -> None:
        """ADR-0025 §3 H3 的 host 側複驗（本 corpus 皆單窗格可取完）。"""
        for fixture in FIXTURES:
            with self.subTest(fixture=fixture):
                source_sha256 = self.stage(P7_CORPUS / fixture)
                single = self.host.invoke(
                    self.project_request(fixture, source_sha256, "projection-single")
                )
                self.assertEqual(single.exit_code, 0, single.response)
                self.assertEqual(
                    self.collect_windows(fixture, source_sha256),
                    single.response["result"]["nodes"],
                )

    def test_offset超過總節點數回傳空窗格(self) -> None:
        fixture = "P7-ODT-STYLE-CHAIN.odt"
        source_sha256 = self.stage(P7_CORPUS / fixture)
        result = self.host.invoke(
            self.project_request(fixture, source_sha256, "projection-past-end", 9999)
        )
        self.assertEqual(result.exit_code, 0, result.response)
        projection = result.response["result"]
        self.assertEqual(projection["nodes"], [])
        self.assertEqual(projection["window"]["returnedNodeCount"], 0)
        self.assertIsNone(projection["window"]["nextOffset"])
        # 總數仍如實回報，呼叫方不會誤以為文件是空的。
        self.assertGreater(projection["stats"]["nodeCount"], 0)

    def test_來源指紋不符即拒絕(self) -> None:
        fixture = "P7-ODT-AUTOMATIC.odt"
        self.stage(P7_CORPUS / fixture)
        result = self.host.invoke(self.project_request(fixture, "0" * 64, "projection-sha"))
        self.assertNotEqual(result.exit_code, 0, result.response)
        self.assertEqual(result.response["error"]["code"], "SOURCE_HASH_MISMATCH")

    def fence_request(
        self,
        fixture: str,
        source_sha256: str,
        operation: str,
        anchor: str,
    ) -> dict:
        arguments = (
            {"propertyKey": "style:paragraph-properties/fo:orphans", "propertyValue": "3"}
            if operation == "set_style_properties"
            else {"styleName": "P1"}
        )
        operation_version = {
            "set_style_properties": 7,
            "reanchor_paragraph_style": 3,
        }[operation]
        return {
            "protocolVersion": 1,
            "requestId": f"fence-{operation}-{anchor.replace('/', '-')}",
            "action": "apply",
            "source": fixture,
            "expectedSourceSha256": source_sha256,
            "output": "output/fence.odt",
            "operations": [
                {
                    "name": operation,
                    "operationVersion": operation_version,
                    "target": {
                        "documentFamily": "text",
                        "anchorType": "paragraph-path",
                        "anchor": anchor,
                    },
                    "arguments": arguments,
                    "preconditions": {"expectedStyleName": "P1"},
                }
            ],
            "options": {"validationProfile": "strict-odf", "mode": "plan"},
        }

    # ADR-0091 §2.2 第 2 點／§4.8：表列位址不被樣式操作受理，經 protocol 邊界。
    #
    # 投影自 ADR-0091 起產出 `table-row`／`table-column` 位址，而樣式操作的落點
    # 述詞仍是「必須是 `text:p` 或 `text:h`」。八個結局（兩個操作 × 四個位址）：
    # `SYN-ROW-TARGET.odt` 的 `office:text` 第 0 個元素子節點是
    # `text:sequence-decls`，故表格在 `1`、表列在 `1/1`、其後段落在 `2`、
    # 清單在 `3`、標題在 `4`。
    #
    # **斷言逐字釘在 `error.code` 上，不是 `status`**（§4.8 兩席各自實測）：
    # 移除圍欄之後落點仍是 `table:table-row`，其後的 `expectedStyleName` 前置條件
    # 立刻不符，`status` 仍是 `error`，只是碼變成
    # `OPERATION_STYLE_PRECONDITION_MISMATCH`。若照 `status` 斷言，日後刪掉圍欄時
    # 本測試照樣綠。
    #
    # **四個位址而不是兩個**（`T-0091-1`）：`text:list` 使「只特判
    # `table:table-row`」的落地轉紅；兩個綠側位址使「該操作對本文件一律失敗」的
    # 落地轉紅，`text:h` 另使「只認 `text:p`」的落地轉紅。
    #
    # **本說明刻意是註解而不是 docstring**：`unittest -v` 會把 docstring 的首行
    # 印在測試名的**下一行**，而 ADR-0091 §4.11 的量具 `test_presence.py` 要求
    # 該名以同一行的 ` ... ok` 結束（其 `greenInVerbose`）。帶 docstring 即讓
    # 判準 11 讀不到綠側——落地時實測過。
    def test_表列位址不被樣式操作接受(self) -> None:
        fixture = "SYN-ROW-TARGET.odt"
        source_sha256 = self.stage(PROJECTION_FIXTURES / fixture)
        rejected = {"table-row": "1/1", "text-list": "3"}
        accepted = {"text-p": "2", "text-h": "4"}
        for operation in ("set_style_properties", "reanchor_paragraph_style"):
            for label, anchor in rejected.items():
                with self.subTest(operation=operation, anchor=label):
                    result = self.host.invoke(
                        self.fence_request(fixture, source_sha256, operation, anchor)
                    )
                    self.assertEqual(result.response["status"], "error", result.response)
                    self.assertEqual(
                        result.response["error"]["code"],
                        "OPERATION_STYLE_TARGET_INVALID",
                        result.response,
                    )
            for label, anchor in accepted.items():
                with self.subTest(operation=operation, anchor=label):
                    result = self.host.invoke(
                        self.fence_request(fixture, source_sha256, operation, anchor)
                    )
                    self.assertEqual(result.exit_code, 0, result.response)
                    self.assertEqual(result.response["status"], "success", result.response)


if __name__ == "__main__":
    unittest.main()
