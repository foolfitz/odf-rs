# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0029 §4：`repair` action 的驗收 gate。

最承重的案例是 `test_輸出仍不合規仍回成功且如實回報`——那是 §2.5 的核心語意
（`repair` 的 success 意義是「產出了一份如實描述的文件」，不是「產出了一份
合規文件」）。沒有它，整份 ADR 的語意就沒有被釘住。

輸入為 `fixtures/real-world/corpus-lock.json` 登錄的真實文件（ADR-0028 以引用
登錄，不收錄）。corpus 不可得時 `RepairActionTests` 整組 **skip**——依 ADR-0028 §2.2，
該 corpus 不是回歸 gate，缺檔時靜默通過比沒有 gate 更糟，故明確 skip 而非假裝通過。
`RepairCapabilityTests` 與 `ProtocolTestOperationBuildTests` 不需要 corpus、永不 skip。
"""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
import zipfile

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
LOCK = ROOT / "fixtures/real-world/corpus-lock.json"
CHECKOUT_ENV = "ODF_RS_REAL_WORLD_CORPUS"

# 有未使用 paragraph automatic style、且驗證判定為 invalid（非 undetermined）者。
REPAIRABLE = "商業登記申請書.odt"
# paragraph automatic style 全部有使用者 → G-2 必然不改善。
UNIMPROVABLE = "02子女教育補助預借與請領.odt"


def corpus_checkout() -> pathlib.Path | None:
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    for candidate in (os.environ.get(CHECKOUT_ENV), lock["source"].get("localHint")):
        if candidate and pathlib.Path(candidate).is_dir():
            return pathlib.Path(candidate)
    return None


def fetch(checkout: pathlib.Path, name: str) -> bytes | None:
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    entry = next((d for d in lock["documents"] if d["name"] == name), None)
    if entry is None:
        return None
    result = subprocess.run(
        ["git", "-C", str(checkout), "cat-file", "blob", entry["blob"]], capture_output=True
    )
    if result.returncode != 0:
        return None
    if hashlib.sha256(result.stdout).hexdigest() != entry["sha256"]:
        return None
    return result.stdout


CHECKOUT = corpus_checkout()


@unittest.skipIf(CHECKOUT is None, f"真實文件 corpus 不可得（可設 ${CHECKOUT_ENV}）")
class RepairActionTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置帶 protocol-test-operation feature 的 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-repair-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage(self, name: str) -> str:
        data = fetch(CHECKOUT, name)
        if data is None:
            self.skipTest(f"corpus 缺 {name} 或指紋不符")
        (self.workspace / "doc.odt").write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def repair_request(
        self,
        source_sha256: str,
        mode: str,
        plan_sha256: str | None = None,
        sabotage: bool = False,
        output: str = "output/fixed.odt",
    ) -> dict:
        request = {
            "protocolVersion": 1,
            "requestId": f"repair-{mode}",
            "action": "repair",
            "source": "doc.odt",
            "expectedSourceSha256": source_sha256,
            "output": output,
            "operations": [
                {
                    "name": "experimental_drop_unused_paragraph_styles",
                    "operationVersion": 0,
                    "target": {"documentFamily": "text", "scope": "document"},
                    "arguments": {"sabotagePart": "styles.xml"} if sabotage else {},
                }
            ],
            "options": {"validationProfile": "strict-odf", "mode": mode},
        }
        if plan_sha256 is not None:
            request["expectedPlanSha256"] = plan_sha256
        return request

    def plan_then_commit(self, name: str, **kwargs):
        source_sha256 = self.stage(name)
        plan = self.host.invoke(self.repair_request(source_sha256, "plan", **kwargs))
        if plan.exit_code != 0:
            return plan, None
        commit = self.host.invoke(
            self.repair_request(
                source_sha256, "commit", plan.response["result"]["planSha256"], **kwargs
            )
        )
        return plan, commit

    # ---- §4 gate 2 ----

    def test_對schema不合規來源可完成plan_commit(self) -> None:
        plan, commit = self.plan_then_commit(REPAIRABLE)
        self.assertEqual(plan.exit_code, 0, plan.response)
        self.assertEqual(commit.exit_code, 0, commit.response)
        result = commit.response["result"]
        self.assertEqual(result["kind"], "repair")
        self.assertEqual(result["mode"], "commit")
        self.assertEqual(result["rewrittenParts"], ["content.xml"])
        self.assertTrue((self.workspace / "output/fixed.odt").is_file())

    def test_輸出仍不合規仍回成功且如實回報(self) -> None:
        """ADR-0029 §2.5 的核心語意；`R-3` 指出的最承重案例。"""
        plan, commit = self.plan_then_commit(REPAIRABLE)
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["status"], "success")

        result = commit.response["result"]
        self.assertEqual(
            result["sourceValidation"]["verdict"], "invalid", "輸入本來就不合規"
        )
        self.assertEqual(
            result["outputValidation"]["verdict"],
            "invalid",
            "輸出仍不合規——但這不影響 success",
        )
        self.assertIn("errorCodes", result["outputValidation"])
        self.assertTrue(result["outputValidation"]["errorCodes"], "須如實列出 error 碼")
        self.assertTrue(result["baselineAvailable"])
        self.assertEqual(result["newErrorCodes"], [], "修復不得使判定變壞")

    def test_度量未改善時拒絕且零輸出(self) -> None:
        plan, _ = self.plan_then_commit(UNIMPROVABLE)
        self.assertEqual(plan.exit_code, 5, plan.response)
        self.assertEqual(
            plan.response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED"
        )
        self.assertFalse((self.workspace / "output/fixed.odt").exists())

    def test_冪等重跑第二次以終止訊號失敗(self) -> None:
        """ADR-0029 §2.3 `R-10`：嚴格改善的語意後果，是終止訊號不是異常。"""
        _, commit = self.plan_then_commit(REPAIRABLE)
        self.assertEqual(commit.exit_code, 0, commit.response)

        repaired = (self.workspace / "output/fixed.odt").read_bytes()
        (self.workspace / "doc.odt").write_bytes(repaired)
        again = self.host.invoke(
            self.repair_request(hashlib.sha256(repaired).hexdigest(), "plan",
                                output="output/second.odt")
        )
        self.assertEqual(again.exit_code, 5, again.response)
        self.assertEqual(again.response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED")

    def test_g1違反時拒絕且零輸出(self) -> None:
        source_sha256 = self.stage(REPAIRABLE)
        plan = self.host.invoke(
            self.repair_request(source_sha256, "plan", sabotage=True, output="output/sab.odt")
        )
        # plan 必須預測 commit：G-1 於 plan 階段即攔下。
        self.assertEqual(plan.exit_code, 5, plan.response)
        self.assertEqual(
            plan.response["error"]["code"], "REPAIR_PRESERVATION_VIOLATION"
        )
        self.assertTrue(plan.response["diagnostics"], "須指出是哪個未宣告的 part")
        self.assertEqual(plan.response["diagnostics"][0]["part"], "styles.xml")
        self.assertFalse((self.workspace / "output/sab.odt").exists())

    def test_未修改的part逐byte保留(self) -> None:
        """`G-1` 的實質：宣告集合以外的 part 一個 byte 都不得變。"""
        source_sha256 = self.stage(REPAIRABLE)
        before = {}
        with zipfile.ZipFile(self.workspace / "doc.odt") as archive:
            for info in archive.infolist():
                before[info.filename] = hashlib.sha256(archive.read(info.filename)).hexdigest()

        plan = self.host.invoke(self.repair_request(source_sha256, "plan"))
        commit = self.host.invoke(
            self.repair_request(source_sha256, "commit", plan.response["result"]["planSha256"])
        )
        self.assertEqual(commit.exit_code, 0, commit.response)

        with zipfile.ZipFile(self.workspace / "output/fixed.odt") as archive:
            for info in archive.infolist():
                digest = hashlib.sha256(archive.read(info.filename)).hexdigest()
                if info.filename == "content.xml":
                    self.assertNotEqual(digest, before[info.filename], "宣告的 part 應已改變")
                else:
                    self.assertEqual(
                        digest, before.get(info.filename), f"{info.filename} 必須逐 byte 保留"
                    )

    def test_來源檔本身不被改動(self) -> None:
        source_sha256 = self.stage(REPAIRABLE)
        plan = self.host.invoke(self.repair_request(source_sha256, "plan"))
        self.host.invoke(
            self.repair_request(source_sha256, "commit", plan.response["result"]["planSha256"])
        )
        actual = hashlib.sha256((self.workspace / "doc.odt").read_bytes()).hexdigest()
        self.assertEqual(actual, source_sha256)

    # ---- §2.6 分區 ----

    def test_repair拒絕production操作(self) -> None:
        source_sha256 = self.stage(REPAIRABLE)
        request = self.repair_request(source_sha256, "plan")
        request["operations"] = [
            {
                "name": "reanchor_paragraph_style",
                "operationVersion": 3,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "paragraph-path",
                    "anchor": "0",
                },
                "arguments": {"styleName": "Standard"},
                "preconditions": {"expectedStyleName": "Standard"},
            }
        ]
        with self.assertRaises(Exception):
            # host 端的 request schema 驗證即應拒絕（repairOperation 的 oneOf 不含它）
            self.host.invoke(request)

    def test_apply拒絕repair操作(self) -> None:
        source_sha256 = self.stage(REPAIRABLE)
        request = {
            "protocolVersion": 1,
            "requestId": "apply-repairop",
            "action": "apply",
            "source": "doc.odt",
            "expectedSourceSha256": source_sha256,
            "output": "output/x.odt",
            "operations": [
                {
                    "name": "experimental_drop_unused_paragraph_styles",
                    "operationVersion": 0,
                    "target": {"documentFamily": "text", "scope": "document"},
                    "arguments": {},
                }
            ],
            "options": {"validationProfile": "strict-odf", "mode": "plan"},
        }
        with self.assertRaises(Exception):
            self.host.invoke(request)


class RepairCapabilityTests(unittest.TestCase):
    """不需要 corpus：capabilities 的形態（`R-9`）。"""

    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-repair-cap-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        shutil.copyfile(
            ROOT / "fixtures/p7/corpus/P7-ODT-STYLE-CHAIN.odt", self.workspace / "doc.odt"
        )
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_capabilities列出repair且與production操作分開(self) -> None:
        digest = hashlib.sha256((self.workspace / "doc.odt").read_bytes()).hexdigest()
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
        capabilities = result.response["result"]["capabilities"]
        self.assertIn("repair", capabilities["actions"])
        self.assertIn("repairOperations", capabilities)
        production = {item["name"] for item in capabilities["operations"]}
        repairs = {item["name"] for item in capabilities["repairOperations"]}
        self.assertFalse(production & repairs, "兩套詞彙不得相交")
        self.assertNotIn(
            "experimental_drop_unused_paragraph_styles",
            repairs,
            "測試操作不得出現在 capabilities（ADR-0029 §2.6.1）",
        )


class ProtocolTestOperationBuildTests(unittest.TestCase):
    """不需要 corpus、永不 skip：證明受測 binary 帶 `protocol-test-operation` feature 建置。

    `T-0087-6`（`reviews/LEDGER.md` 缺陷工單池）：ADR-0087 §5 判準 4 的指令是
    `python3 -m unittest tests.host.test_repair -v`。corpus 不可得時 `RepairActionTests`
    整組 skip，剩下的 `RepairCapabilityTests` 不送任何 feature 專屬操作，故一個過期的
    普通 binary 也能讓該指令 `OK`，feature 專屬路徑零行使。

    本類對兩個 feature-gated 測試操作各送一個 plan request，斷言它**未被當作未知操作
    拒絕**（不是 `OPERATION_UNSUPPORTED`／`PROTOCOL_INVALID_REQUEST`）。沒有 feature 的
    binary 對兩者皆回 `PROTOCOL_INVALID_REQUEST`——apply 側於 `valid_operation_request`、
    repair 側於 `parse_repair_operation`，皆以 `cfg!(feature = "protocol-test-operation")`
    守門——本類即 **FAIL**（非 skip）。只斷言接受，不釘 fixture 上的操作結果
    （P7-ODT-STYLE-CHAIN 的 repair plan 回 `REPAIR_METRIC_NOT_IMPROVED` 是 fixture 性質，
    與 feature 無關）。
    """

    REJECTED_AS_UNKNOWN = ("OPERATION_UNSUPPORTED", "PROTOCOL_INVALID_REQUEST")
    BUILD_HINT = (
        "binary 未帶 protocol-test-operation feature："
        "先 cargo build -p odf-tool --features protocol-test-operation"
    )

    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置帶 protocol-test-operation feature 的 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-feature-build-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage_fixture(self, relative: str) -> str:
        data = (ROOT / relative).read_bytes()
        (self.workspace / "doc.odt").write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def assert_accepted(self, result) -> None:
        response = result.response
        if response["status"] == "success":
            return
        code = response["error"]["code"]
        self.assertNotIn(code, self.REJECTED_AS_UNKNOWN, f"{self.BUILD_HINT}（回 {code}）")

    def test_repair測試操作被feature_build接受(self) -> None:
        """`experimental_drop_unused_paragraph_styles` v0：repair 側的 feature-gated 操作。"""
        source_sha256 = self.stage_fixture("fixtures/p7/corpus/P7-ODT-STYLE-CHAIN.odt")
        result = self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "feature-repair",
                "action": "repair",
                "source": "doc.odt",
                "expectedSourceSha256": source_sha256,
                "output": "output/fixed.odt",
                "operations": [
                    {
                        "name": "experimental_drop_unused_paragraph_styles",
                        "operationVersion": 0,
                        "target": {"documentFamily": "text", "scope": "document"},
                        "arguments": {},
                    }
                ],
                "options": {"validationProfile": "strict-odf", "mode": "plan"},
            }
        )
        self.assert_accepted(result)

    def test_apply測試操作被feature_build接受(self) -> None:
        """`experimental_replace_text` v0：apply 側的 feature-gated 操作。"""
        source_sha256 = self.stage_fixture("fixtures/phase2/P2-ODT.odt")
        result = self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "feature-apply",
                "action": "apply",
                "source": "doc.odt",
                "expectedSourceSha256": source_sha256,
                "output": "output/result.odt",
                "operations": [
                    {
                        "name": "experimental_replace_text",
                        "operationVersion": 0,
                        "target": "bookmark:p2-target",
                        "arguments": {"replacementText": "Phase 4 已修改"},
                        "preconditions": {
                            "currentTextSha256": "c9db755bbe7cf30b53728173126e56ad64f32998da99fbae5956385dfedfa0da",
                            "expectedMatches": 1,
                        },
                    }
                ],
                "options": {
                    "validationProfile": "strict-odf",
                    "odfVersion": "1.4",
                    "mode": "plan",
                },
            }
        )
        self.assert_accepted(result)


if __name__ == "__main__":
    unittest.main()
