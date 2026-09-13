# SPDX-License-Identifier: MIT OR Apache-2.0
"""Acceptance gate for `repair`'s validation-verdict attempt policy.

Built entirely on a self-produced fixture
(`fixtures/p7/repair/P7-REPAIR-OVERSIZE.odt`, whose XML under validation
totals 589,047 bytes against a 524,288 threshold), so it runs to completion
without any corpus.

Two load-bearing cases:

- `test_oversize_repair_skips_the_verdict_attempt_and_commit_still_completes`:
  pins the verdict to `undetermined` plus
  `VALIDATION_NOT_ATTEMPTED_SIZE_LIMIT`, so commit is no longer burned
  through by a wall-clock leak.
- `test_validate_on_the_same_document_still_gets_a_verdict`: the scope
  boundary — skipping the attempt applies only to `repair`'s reporting path,
  and `validate`'s contract is still to obtain a verdict.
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
# Every request in this file uses strict-odf; a verdict must carry a profile.
PROFILE = "strict-odf"
# delete's production version is read from the registry and **not
# hardcoded** — a hardcoded version would, after the next bump, get blocked
# by the version gate as `PROTOCOL_INVALID_REQUEST`, and none of the verdict
# path this file claims to test would run at all.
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
            self.fail("build the odf-tool binary first")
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

    # ---- Over the threshold -> skip the attempt, commit still completes ----

    def test_oversize_repair_skips_the_verdict_attempt_and_commit_still_completes(self) -> None:
        plan, commit = self.plan_then_commit(OVERSIZE)
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["status"], "success")

        result = commit.response["result"]
        for side in ("sourceValidation", "outputValidation"):
            self.assertEqual(
                result[side],
                # A verdict must carry `profile` -- with three profiles now
                # coexisting, "not validated" must also say **which**
                # conformance class was not validated.
                {"verdict": "undetermined", "cause": SIZE_LIMIT,
                 "profile": PROFILE},
                f"{side} must be not-attempted (over the threshold), with the cause and profile reported faithfully",
            )
        self.assertFalse(result["baselineAvailable"], "neither side has a verdict, so no baseline is available")
        self.assertNotIn("newErrorCodes", result)
        self.assertTrue((self.workspace / "output/fixed.odt").is_file())

    def test_plan_phase_cause_is_by_design_not_attempted(self) -> None:
        source_sha256 = self.stage(OVERSIZE)
        plan = self.host.invoke(self.repair_request(source_sha256, "plan"))
        self.assertEqual(plan.exit_code, 0, plan.response)
        self.assertEqual(
            plan.response["result"]["sourceValidation"],
            # plan does not obtain a verdict by design, but it must still
            # state which profile was not validated.
            {"verdict": "undetermined", "cause": PLAN_PHASE, "profile": PROFILE},
        )

    # ---- Scope boundary: the validate action does not pre-judge ----

    def test_validate_on_the_same_document_still_gets_a_verdict(self) -> None:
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
            "validate on an over-threshold document must still obtain a verdict -- skipping the attempt applies only to repair's reporting path",
        )

    # ---- No regression below the threshold ----

    def test_documents_below_the_threshold_still_get_a_verdict_as_before(self) -> None:
        _, commit = self.plan_then_commit(UNDERSIZE)
        self.assertEqual(commit.exit_code, 0, commit.response)
        result = commit.response["result"]
        for side in ("sourceValidation", "outputValidation"):
            self.assertEqual(
                result[side]["verdict"], "valid", f"{side} must be a completed verdict"
            )
            self.assertNotIn("cause", result[side], "cause belongs only to undetermined")
            self.assertEqual(result[side]["profile"], PROFILE,
                             "a completed verdict must likewise state which conformance class it is against")
        self.assertFalse(
            result["baselineAvailable"], "neither side is invalid, so no error-code baseline applies"
        )

    # ---- cause is schema-enforced, not a convention ----

    def test_undetermined_without_a_cause_is_rejected_by_the_response_schema(self) -> None:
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
            # A missing `profile` must likewise be rejected by the schema --
            # without it, `"verdict": "valid"` is ambiguous now that three
            # profiles coexist.
            {"verdict": "undetermined", "cause": SIZE_LIMIT},
            {"verdict": "valid"},
        ):
            with self.subTest(rejected=rejected):
                with self.assertRaises(SchemaViolation):
                    verdict_schema.validate(rejected)


if __name__ == "__main__":
    unittest.main()
