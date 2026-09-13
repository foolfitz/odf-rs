# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0027：資源邊界拒絕必須指得出是哪一道邊界。

`RESOURCE_VALIDATION_LIMIT` 是 `LIMIT_*`／`XML_LIMIT_*` 的摺疊碼，公開碼維持
凍結；具體邊界改由 `diagnostics[].cause` 與 `part` 帶出。ADR-0024 §7 的
「未定位是哪一項上限」即此資訊缺失的直接後果。
"""
import hashlib
import os
import pathlib
import shutil
import tempfile
import unittest
import zipfile

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
BASE_FIXTURE = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ResourceLimitDiagnosticTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-limit-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage_ratio_violation(self) -> str:
        """造一份壓縮比遠超 1000:1 上限的文件（ADR-0026 的上限值）。"""
        target = self.workspace / "ratio.odt"
        shutil.copyfile(BASE_FIXTURE, target)
        with zipfile.ZipFile(target, "a", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("Pictures/huge.emf", b"\0" * (8 * 1024 * 1024))
        return sha256(target)

    def inspect_request(self, source: str, source_sha256: str) -> dict:
        return {
            "protocolVersion": 1,
            "requestId": "limit-inspect",
            "action": "inspect",
            "source": source,
            "expectedSourceSha256": source_sha256,
            "options": {},
        }

    def test_觸限拒絕帶得出具體邊界與部位(self) -> None:
        source_sha256 = self.stage_ratio_violation()
        result = self.host.invoke(self.inspect_request("ratio.odt", source_sha256))

        self.assertNotEqual(result.exit_code, 0, result.response)
        self.assertEqual(result.response["status"], "error")
        # 公開碼凍結不變
        self.assertEqual(
            result.response["error"]["code"], "RESOURCE_VALIDATION_LIMIT"
        )

        diagnostics = result.response["diagnostics"]
        self.assertTrue(diagnostics, "摺疊碼必須附上可定位的診斷")
        diagnostic = diagnostics[0]
        self.assertEqual(diagnostic["code"], "ODF_VALIDATION_RESOURCE_LIMIT")
        self.assertEqual(diagnostic["category"], "resourceLimit")
        self.assertEqual(
            diagnostic["cause"],
            "LIMIT_COMPRESSION_RATIO_EXCEEDED",
            "cause 必須指出是哪一道邊界",
        )
        self.assertEqual(diagnostic["part"], "Pictures/huge.emf")

    def test_合法文件不因本變更產生額外診斷(self) -> None:
        target = self.workspace / "clean.odt"
        shutil.copyfile(BASE_FIXTURE, target)
        result = self.host.invoke(self.inspect_request("clean.odt", sha256(target)))
        self.assertEqual(result.exit_code, 0, result.response)
        self.assertEqual(result.response["diagnostics"], [])


if __name__ == "__main__":
    unittest.main()
