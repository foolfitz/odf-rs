# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0069 `K-6`：三個唯讀 kind 的讀取契約版本戳，**自呼叫端觀測**。

`K-6` 課下的 cargo 測試比的是 schema 的兩處宣告與 build 常數；它從不觀測引擎
送出什麼。ADR-0069 落地時 `"kind": "validate"` 有**三個**送出點而只改了兩個，
於是 `apply` 對不合規來源的拒絕回應缺 required 的 `readContractVersion`——
431 根 cargo 測試、177 根 host 測試、`verify-protocol` 全數保持綠色，因為
**沒有任何測試以 `action: apply` 打一份不合規的來源**
（`adr-0069-rev1-review.md` 的 `A1`）。

本檔補的就是那個缺口，而且是自消費端補：`RustToolHost.invoke()` 以 response
schema 驗證工具的回應，缺欄位即 `HOST_RESPONSE_SCHEMA_INVALID`。修法落地前，
本檔的 `test_apply拒絕不合規來源時附帶的validateResult帶版本戳` 直接拋該錯誤。

`readContracts` 的廣告面另在此比對——廣告與回應分歧，呼叫端會拿到一個
「廣告說 1、回應說別的」的管道，那正是版本戳存在的理由被抵銷。
"""
import hashlib
import os
import pathlib
import shutil
import tempfile
import unittest

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
EXTENDED = ROOT / "fixtures/p7/extended"
P7_CORPUS = ROOT / "fixtures/p7/corpus"

# 一份 `strict-odf` 下不合規的來源——`apply` 必須在前置驗證即拒絕。
NON_CONFORMING = "P7-EXT-FOREIGN.odt"
CONFORMING = "P7-ODT-STYLE-CHAIN.odt"


class ReadContractTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-readcontract-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage(self, source: pathlib.Path) -> str:
        shutil.copyfile(source, self.workspace / source.name)
        return hashlib.sha256((self.workspace / source.name).read_bytes()).hexdigest()

    def advertised(self, fixture: str, source_sha256: str) -> dict:
        """capability 廣告只在 `inspect` 的回應裡——沒有獨立的 capabilities action。"""
        response = self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "rc-caps",
                "action": "inspect",
                "source": fixture,
                "expectedSourceSha256": source_sha256,
                "options": {},
            }
        ).response
        return response["result"]["capabilities"]["readContracts"]

    def apply_request(self, fixture: str, source_sha256: str) -> dict:
        return {
            "protocolVersion": 1,
            "requestId": "rc-apply",
            "action": "apply",
            "source": fixture,
            "expectedSourceSha256": source_sha256,
            "output": "output/result.odt",
            "operations": [
                {
                    "name": "create_paragraph_style",
                    "operationVersion": 3,
                    "target": {
                        "documentFamily": "text",
                        "anchorType": "style-catalog",
                        "anchor": "ReadContractProbe",
                    },
                    "arguments": {
                        "styleProperties": [
                            {
                                "propertyKey": "style:text-properties/fo:color",
                                "propertyValue": "#0070c0",
                            }
                        ]
                    },
                    "preconditions": {"expectedAbsent": True},
                }
            ],
            "options": {
                "validationProfile": "strict-odf",
                "odfVersion": "1.4",
                "mode": "plan",
            },
        }

    def test_apply拒絕不合規來源時附帶的validateResult帶版本戳(self) -> None:
        """`A1` 的回歸測試。這條路徑此前完全沒有測試走過。"""
        source_sha256 = self.stage(EXTENDED / NON_CONFORMING)
        # invoke() 本身以 response schema 驗證工具回應；缺欄位在此即拋出。
        result = self.host.invoke(self.apply_request(NON_CONFORMING, source_sha256))
        self.assertEqual(result.response["status"], "error")
        self.assertEqual(result.response["error"]["code"], "SOURCE_DOCUMENT_INVALID")
        attached = result.response["result"]
        self.assertEqual(attached["kind"], "validate")
        self.assertEqual(
            attached["readContractVersion"],
            self.advertised(NON_CONFORMING, source_sha256)["validate"],
            "apply 拒絕所附的驗證報告，其讀取契約戳記與 capability 廣告分歧",
        )

    def test_三個唯讀動作各自送出與廣告一致的版本戳(self) -> None:
        source_sha256 = self.stage(P7_CORPUS / CONFORMING)
        advertised = self.advertised(CONFORMING, source_sha256)
        self.assertEqual(sorted(advertised), ["inspect", "project", "validate"])
        for action in ("inspect", "project", "validate"):
            with self.subTest(action=action):
                request = {
                    "protocolVersion": 1,
                    "requestId": f"rc-{action}",
                    "action": action,
                    "source": CONFORMING,
                    "expectedSourceSha256": source_sha256,
                }
                request["options"] = (
                    {"validationProfile": "strict-odf", "odfVersion": "1.4"}
                    if action == "validate"
                    else {}
                )
                response = self.host.invoke(request).response
                self.assertEqual(response["status"], "success", response)
                self.assertEqual(
                    response["result"]["readContractVersion"],
                    advertised[action],
                    f"{action}：回應的讀取契約戳記與 capability 廣告分歧",
                )


if __name__ == "__main__":
    unittest.main()
