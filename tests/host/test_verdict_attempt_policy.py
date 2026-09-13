# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0031 §4：`repair` 驗證判定嘗試政策的驗收 gate。

全部建立在自產 fixture（`fixtures/p7/repair/P7-REPAIR-OVERSIZE.odt`，受驗
XML bytes 總和 589,047 > 門檻 524,288）上，無 corpus 亦可完整執行。

兩個承重案例：

- `test_超門檻修復不嘗試判定且commit完成`——gate 6 的釘子：判定回
  `undetermined` ＋ `VALIDATION_NOT_ATTEMPTED_SIZE_LIMIT`，commit 不再被
  wall-clock 洩漏燒穿。
- `test_同一文件validate仍取得判定`——ADR-0031 §2.3 的範圍界線：預判只
  存在於 `repair` 的回報路徑，`validate` action 的契約仍是取得判定。
"""
import hashlib
import json
import pathlib
import os
import shutil
import tempfile
import unittest

from odf_rs_lab import RustToolHost, ToolConfig
from odf_rs_lab.schema import SchemaViolation, StrictSchema

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
FIXTURES = ROOT / "fixtures/p7/repair"

OVERSIZE = "P7-REPAIR-OVERSIZE.odt"
UNDERSIZE = "P7-REPAIR-ORPHANS.odt"
SIZE_LIMIT = "VALIDATION_NOT_ATTEMPTED_SIZE_LIMIT"
PLAN_PHASE = "VALIDATION_NOT_ATTEMPTED_PLAN_PHASE"
# 本檔全部請求都用 strict-odf；ADR-0038 §2.5 起判定必帶 profile。
PROFILE = "strict-odf"
# delete 的 production 版本自 registry 取，**不寫死**——寫死的版本在升版後
# 會被版本閘擋成 `PROTOCOL_INVALID_REQUEST`，本檔宣稱在測的判定路徑一步都跑不到。
DELETE_VERSION = next(
    entry["operationVersion"]
    for entry in json.loads(
        (ROOT / "schemas/operations/registry.json").read_text()
    )["repairOperations"]
    if entry["name"] == "delete_unused_automatic_styles" and entry.get("production")
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class VerdictAttemptPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("先建置 odf-tool binary")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-verdict-host-")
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

    def repair_request(
        self, source_sha256: str, mode: str, plan_sha256: str | None = None
    ) -> dict:
        request = {
            "protocolVersion": 1,
            "requestId": f"verdict-{mode}",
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
        plan = self.host.invoke(self.repair_request(source_sha256, "plan"))
        self.assertEqual(plan.exit_code, 0, plan.response)
        commit = self.host.invoke(
            self.repair_request(
                source_sha256, "commit", plan.response["result"]["planSha256"]
            )
        )
        return plan, commit

    # ---- ADR-0031 §4 gate 2：超門檻 → 不嘗試，commit 完成 ----

    def test_超門檻修復不嘗試判定且commit完成(self) -> None:
        plan, commit = self.plan_then_commit(OVERSIZE)
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["status"], "success")

        result = commit.response["result"]
        for side in ("sourceValidation", "outputValidation"):
            self.assertEqual(
                result[side],
                # ADR-0038 §2.5：判定必帶 `profile`——三個 profile 並存後，
                # 「沒去驗」也要說是**哪一個一致性類別**沒去驗。
                {"verdict": "undetermined", "cause": SIZE_LIMIT,
                 "profile": PROFILE},
                f"{side} 須為未嘗試（超門檻），且 cause 與 profile 如實",
            )
        self.assertFalse(result["baselineAvailable"], "兩端皆無判定，基準線不可得")
        self.assertNotIn("newErrorCodes", result)
        self.assertTrue((self.workspace / "output/fixed.odt").is_file())

    def test_plan階段cause為依設計不取得(self) -> None:
        source_sha256 = self.stage(OVERSIZE)
        plan = self.host.invoke(self.repair_request(source_sha256, "plan"))
        self.assertEqual(plan.exit_code, 0, plan.response)
        self.assertEqual(
            plan.response["result"]["sourceValidation"],
            # plan 依設計不取得判定，但仍須說明是哪個 profile 沒去驗
            # （ADR-0038 §2.5）。
            {"verdict": "undetermined", "cause": PLAN_PHASE, "profile": PROFILE},
        )

    # ---- ADR-0031 §2.3 範圍界線：validate action 不預判 ----

    def test_同一文件validate仍取得判定(self) -> None:
        source_sha256 = self.stage(OVERSIZE)
        validate = self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "verdict-validate",
                "action": "validate",
                "source": "doc.odt",
                "expectedSourceSha256": source_sha256,
                "options": {"validationProfile": "strict-odf"},
            }
        )
        self.assertEqual(validate.exit_code, 0, validate.response)
        self.assertIs(
            validate.response["result"]["validation"]["valid"],
            True,
            "超門檻文件的 validate 仍須取得判定——預判只存在於 repair 的回報路徑",
        )

    # ---- 門檻下零回歸 ----

    def test_門檻下文件判定照常取得(self) -> None:
        _, commit = self.plan_then_commit(UNDERSIZE)
        self.assertEqual(commit.exit_code, 0, commit.response)
        result = commit.response["result"]
        for side in ("sourceValidation", "outputValidation"):
            self.assertEqual(
                result[side]["verdict"], "valid", f"{side} 須為完成的判定"
            )
            self.assertNotIn("cause", result[side], "cause 只屬於 undetermined")
            self.assertEqual(result[side]["profile"], PROFILE,
                             "完成的判定同樣要說明依哪個一致性類別")
        self.assertFalse(
            result["baselineAvailable"], "兩端皆非 invalid，error 碼基準線不成立"
        )

    # ---- ADR-0031 §2.2：cause 是 schema 強制，不是約定 ----

    def test_undetermined無cause被response_schema拒絕(self) -> None:
        document = json.loads(
            (ROOT / "schemas/protocol/v1/response.schema.json").read_text()
        )
        verdict_schema = StrictSchema(
            {"$ref": "#/$defs/validationVerdict", "$defs": document["$defs"]}
        )
        verdict_schema.validate(
            {"verdict": "undetermined", "cause": SIZE_LIMIT, "profile": PROFILE})
        verdict_schema.validate(
            {"verdict": "invalid", "errorCodes": ["X"], "profile": PROFILE})
        for rejected in (
            {"verdict": "undetermined", "profile": PROFILE},
            {"verdict": "undetermined", "errorCodes": [], "profile": PROFILE},
            {"verdict": "valid", "cause": SIZE_LIMIT, "profile": PROFILE},
            {"verdict": "undetermined", "cause": "NOT_A_REGISTERED_CAUSE",
             "profile": PROFILE},
            # ADR-0038 §2.5：缺 `profile` 同樣須被 schema 拒絕——
            # 沒有它，`"verdict": "valid"` 在三個 profile 並存後是個有歧義的字。
            {"verdict": "undetermined", "cause": SIZE_LIMIT},
            {"verdict": "valid"},
        ):
            with self.subTest(rejected=rejected):
                with self.assertRaises(SchemaViolation):
                    verdict_schema.validate(rejected)


if __name__ == "__main__":
    unittest.main()
