# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0042：validationSummary.validatedParts 的 Host 可觀察契約。"""

import hashlib
import os
import pathlib
import shutil
import tempfile
import unittest

from odf_rs_lab import RustToolHost, ToolConfig


ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
VALID = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
VERSION_CONFLICT = (
    ROOT
    / "tests/host/data/package-crosschecks/PART-VERSION-CONFLICT.odt"
)


class ValidatedPartsTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-validated-parts-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def validate(self, source: pathlib.Path, request_id: str):
        staged = self.workspace / source.name
        shutil.copyfile(source, staged)
        digest = hashlib.sha256(staged.read_bytes()).hexdigest()
        return self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": request_id,
                "action": "validate",
                "source": staged.name,
                "expectedSourceSha256": digest,
                "options": {"validationProfile": "strict-odf"},
            }
        )

    def test_正常odt回報五個已驗證part且依字典序(self) -> None:
        result = self.validate(VALID, "adr0042-validated-parts-nonempty")
        self.assertEqual(result.exit_code, 0, result.response)
        validated = result.response["result"]["validation"]["validatedParts"]
        self.assertEqual(len(validated), 5)
        self.assertTrue(
            all(set(part) == {"part", "schemaAssetId", "schemaValid"} for part in validated)
        )
        parts = [part["part"] for part in validated]
        self.assertEqual(parts, sorted(parts))

    def test_版本無法決定時validatedParts存在且為空陣列(self) -> None:
        # 此來源是已封存的 EXP-P3-004 package-crosschecks 實驗 fixture。
        # 測試只唯讀原檔，先複製到臨時 workspace，實際工具不會接觸封存檔。
        # 這是 Host 測試首次依賴 experiments/：fixtures/ 無同類版本衝突檔，另複製
        # 一份進 fixtures/ 只會重複完全相同的 bytes，故直接引用封存來源較誠實。
        result = self.validate(VERSION_CONFLICT, "adr0042-validated-parts-empty")
        self.assertNotEqual(result.exit_code, 0, result.response)
        validation = result.response["result"]["validation"]
        self.assertIn("validatedParts", validation)
        self.assertEqual(validation["validatedParts"], [])


if __name__ == "__main__":
    unittest.main()
