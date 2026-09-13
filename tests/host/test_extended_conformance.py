# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0038：`extended-odf` profile 的**消費端視角**。

核心測試證明濾除規則本身正確。本檔驗的是不同的東西：那個判定與它跳過了
多少，**到得了呼叫端**，且形狀凍結。

`validate` 對不合規文件回 `status: error` ＋ `SOURCE_DOCUMENT_INVALID`
（既有的凍結行為），故本檔以「成功 ⇔ valid」讀取判定。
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

LOEXT = "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0"


class ExtendedConformanceTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-extended-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def validate(self, source: pathlib.Path, profile: str):
        shutil.copyfile(source, self.workspace / source.name)
        digest = hashlib.sha256((self.workspace / source.name).read_bytes()).hexdigest()
        return self.host.invoke({
            "protocolVersion": 1,
            "requestId": "adr0038-host",
            "action": "validate",
            "source": source.name,
            "expectedSourceSha256": digest,
            "options": {"validationProfile": profile},
        })

    def test_外來內容使strict不過而extended通過(self) -> None:
        source = EXTENDED / "P7-EXT-FOREIGN.odt"

        strict = self.validate(source, "strict-odf")
        self.assertNotEqual(strict.exit_code, 0, strict.response)
        self.assertEqual(strict.response["error"]["code"], "SOURCE_DOCUMENT_INVALID")

        extended = self.validate(source, "extended-odf")
        self.assertEqual(extended.exit_code, 0, extended.response)
        validation = extended.response["result"]["validation"]
        self.assertTrue(validation["valid"])
        self.assertEqual(validation["profile"], "extended-odf")

        # ADR-0038 §2.4：跳過了多少必須看得見，否則 `valid` 隱藏了它的代價。
        filtered = validation["filteredForeign"]
        self.assertEqual(filtered["elements"], 1)
        self.assertEqual(filtered["attributes"], 1)
        self.assertEqual(filtered["namespaces"], [LOEXT])

    def test_真實結構錯誤在兩個profile下都不過(self) -> None:
        """ADR-0038 §4 gate 7 的安全網：`extended-odf` **不是**「什麼都放行」。

        沒有這一條，一個永遠回 `valid` 的實作也會通過上一個測試。
        """
        source = EXTENDED / "P7-EXT-REAL-ERROR.odt"
        for profile in ("strict-odf", "extended-odf"):
            with self.subTest(profile=profile):
                result = self.validate(source, profile)
                self.assertNotEqual(result.exit_code, 0, result.response)
                self.assertEqual(
                    result.response["error"]["code"], "SOURCE_DOCUMENT_INVALID"
                )

    def test_filteredForeign在非extended下存在且為零(self) -> None:
        """§2.4 凍結的表示法：**一律存在**，不省略。

        省略會使「不存在」與「濾了零個」對不知道 profile 的消費端不可區分。
        """
        source = P7_CORPUS / "P7-ODT-STYLE-CHAIN.odt"
        for profile in ("strict-odf", "preservation-lab", "extended-odf"):
            with self.subTest(profile=profile):
                result = self.validate(source, profile)
                self.assertEqual(result.exit_code, 0, result.response)
                validation = result.response["result"]["validation"]
                self.assertIn("filteredForeign", validation)
                self.assertEqual(
                    validation["filteredForeign"],
                    {"elements": 0, "attributes": 0, "namespaces": []},
                    "無外來內容的文件，三個 profile 的濾除量都應為零",
                )
                self.assertEqual(validation["profile"], profile)

    def test_不含外來內容時extended與strict判定相同(self) -> None:
        """§2.2.1 末段的可觀察後果。

        `extended-odf` 在沒濾到東西時**不重新序列化**，故序列化來回本身
        不會成為判定差異的來源。
        """
        source = P7_CORPUS / "P7-ODT-STYLE-CHAIN.odt"
        strict = self.validate(source, "strict-odf").response["result"]["validation"]
        extended = self.validate(source, "extended-odf").response["result"]["validation"]
        for field in ("valid", "schemaValid", "diagnosticCount"):
            self.assertEqual(strict[field], extended[field], field)


if __name__ == "__main__":
    unittest.main()
