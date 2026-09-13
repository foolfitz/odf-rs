# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0057 §5.2：`validate` 的判定可得性與兩個交付表面的等值。

ADR-0057 之前，protocol 表面對 **24/106** 份 package-invalid 文件既不回 `result`
也不回任何 diagnostic——共用前置 `inspect_package()` 失敗即提前返回，
`validate_success()` 從未被呼叫（`engine.rs`）。同一份 core 在 CLI 表面對這 24 份
全部給得出 `valid=false` 與具體 `cause`。那與 `spec/07` §6 明文牴觸。

本檔釘住修復後的性質。**最承重的是 `T2`：全母體逐份等值**——
它是 `spec/01` §8.2 `SC-VALIDATION` 的 protocol 交付子面除外得以解除的機器可查條件
（獨立裁決要求，見 ADR-0057 §3.5）。它刻意**不抽樣**：抽樣會讓「某一類文件在
protocol 面悄悄失去判定」重新變成可能。
"""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
EXTENSIONS = {".odt", ".ods", ".odp", ".odg", ".otp", ".ots", ".ott", ".otg", ".odf", ".odb"}


def corpus() -> list[pathlib.Path]:
    """`EXP-P7-018-R02` 的母體定義：`fixtures/` 排除 `real-world/`（依 ADR-0028 只引用不收錄）。"""
    return sorted(
        path
        for path in (ROOT / "fixtures").rglob("*")
        if path.is_file()
        and path.suffix in EXTENSIONS
        and "real-world" not in path.relative_to(ROOT).parts
    )


class ValidateVerdictAvailabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.skipTest("ODF_RS_TOOL_BINARY 未指向已建置的 odf-tool")
        self.temporary = tempfile.TemporaryDirectory()
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _stage(self, source: pathlib.Path) -> tuple[str, str]:
        name = "doc" + source.suffix
        staged = self.workspace / name
        shutil.copyfile(source, staged)
        return name, hashlib.sha256(staged.read_bytes()).hexdigest()

    def _cli(self, name: str) -> dict:
        completed = subprocess.run(
            [
                os.fspath(BINARY.resolve()),
                "validate",
                "--workspace",
                os.fspath(self.workspace),
                "--source",
                name,
                "--profile",
                "strict-odf",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return json.loads(completed.stdout)

    def _protocol(self, name: str, digest: str, request_id: str):
        return self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": request_id,
                "action": "validate",
                "source": name,
                "expectedSourceSha256": digest,
                "options": {"validationProfile": "strict-odf"},
            }
        )

    def test_T2_全母體逐份protocol判定等值CLI判定(self) -> None:
        fixtures = corpus()
        self.assertGreaterEqual(len(fixtures), 100, "母體異常縮小，等值斷言失去意義")
        missing_result: list[str] = []
        mismatched: list[str] = []
        for index, source in enumerate(fixtures):
            name, digest = self._stage(source)
            cli = self._cli(name)
            report = cli.get("report") or {}
            result = self._protocol(name, digest, f"t2-{index}").response.get("result")
            relative = str(source.relative_to(ROOT))
            if result is None:
                # ADR-0057 §3.1：`validate` 在任何 document-invalid 條件下都必須交付判定。
                missing_result.append(relative)
                continue
            validation = result["validation"]
            if (
                validation["valid"] != report.get("valid")
                or validation["diagnosticCount"] != len(report.get("diagnostics") or [])
            ):
                mismatched.append(relative)
        self.assertEqual(missing_result, [], "protocol 表面缺席判定")
        self.assertEqual(mismatched, [], "兩個交付表面的判定不一致")

    def test_T3_T4_package_invalid拿到result與非空診斷(self) -> None:
        """`fixtures/invalid/` 的 package 層案例：exit 3 ＋ `result` ＋ 非空診斷。

        同時釘住 ADR-0057 §2.7 的不變量（`T4`）：inspection 失敗蘊含 `valid == false`。
        該不變量若破裂，成功臂的 `source_summary()` 會拿不到 `package_media_type`。
        """
        sources = sorted((ROOT / "fixtures/invalid").glob("*"))
        checked = 0
        for index, source in enumerate(sources):
            if source.suffix not in EXTENSIONS:
                continue
            name, digest = self._stage(source)
            cli = self._cli(name)
            report = cli.get("report") or {}
            if report.get("valid") is not False:
                continue
            result = self._protocol(name, digest, f"t3-{index}")
            self.assertEqual(result.exit_code, 3, source.name)
            self.assertEqual(result.response["error"]["code"], "SOURCE_DOCUMENT_INVALID", source.name)
            validation = result.response["result"]["validation"]
            self.assertFalse(validation["valid"], source.name)
            self.assertGreater(len(result.response["diagnostics"]), 0, source.name)
            self.assertEqual(
                [diagnostic.get("cause") for diagnostic in result.response["diagnostics"]],
                [diagnostic.get("cause") for diagnostic in report["diagnostics"]],
                source.name,
            )
            checked += 1
        self.assertGreaterEqual(checked, 15, "invalid 母體異常縮小")

    def test_T5_結構壞且指紋不符回HASH_MISMATCH(self) -> None:
        """ADR-0057 §3.2 的順序變更：契約層先於內容層。"""
        source = ROOT / "fixtures/invalid/INVALID-MANIFEST-DUPLICATE-PATH.odt"
        name, _ = self._stage(source)
        result = self._protocol(name, "0" * 64, "t5")
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(result.response["error"]["code"], "SOURCE_HASH_MISMATCH")

    def test_T6_結構壞且指紋相符仍回result(self) -> None:
        """順序變更不得吃掉正確路徑。"""
        source = ROOT / "fixtures/invalid/INVALID-MANIFEST-DUPLICATE-PATH.odt"
        name, digest = self._stage(source)
        result = self._protocol(name, digest, "t6")
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(result.response["error"]["code"], "SOURCE_DOCUMENT_INVALID")
        self.assertFalse(result.response["result"]["validation"]["valid"])
        self.assertGreater(len(result.response["diagnostics"]), 0)


if __name__ == "__main__":
    unittest.main()
