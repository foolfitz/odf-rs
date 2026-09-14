# SPDX-License-Identifier: MIT OR Apache-2.0
"""Acceptance gate for the `repair` action.

The most load-bearing case is
`test_output_is_still_nonconformant_but_still_returns_success_and_reports_it_honestly`
— that is the core semantics: `repair`'s notion of success is "produced a
document that honestly describes itself," not "produced a conformant
document." Without it, nothing pins down what this whole action actually
means.

Inputs are real-world documents registered in
`fixtures/real-world/corpus-lock.json` (registered by reference, not
vendored). When the corpus is unavailable, the whole `RepairActionTests`
class is **skipped** — that corpus is not a regression gate, and silently
passing when the files are missing would be worse than having no gate at
all, so it skips explicitly instead of pretending to pass.
`RepairCapabilityTests` and `ProtocolTestOperationBuildTests` need no
corpus and never skip.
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

from odf_rs_host import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
LOCK = ROOT / "fixtures/real-world/corpus-lock.json"
CHECKOUT_ENV = "ODF_RS_REAL_WORLD_CORPUS"

# Has an unused paragraph automatic style, and its validation verdict is
# invalid (not undetermined).
REPAIRABLE = "商業登記申請書.odt"
# Every paragraph automatic style has a user -> the metric cannot improve.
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


@unittest.skipIf(CHECKOUT is None, f"the real-world document corpus is unavailable (set ${CHECKOUT_ENV})")
class RepairActionTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary with the protocol-test-operation feature first")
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
            self.skipTest(f"corpus is missing {name} or its fingerprint does not match")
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

    # ---- Happy path ----

    def test_plan_and_commit_succeed_for_a_schema_nonconformant_source(self) -> None:
        plan, commit = self.plan_then_commit(REPAIRABLE)
        self.assertEqual(plan.exit_code, 0, plan.response)
        self.assertEqual(commit.exit_code, 0, commit.response)
        result = commit.response["result"]
        self.assertEqual(result["kind"], "repair")
        self.assertEqual(result["mode"], "commit")
        self.assertEqual(result["rewrittenParts"], ["content.xml"])
        self.assertTrue((self.workspace / "output/fixed.odt").is_file())

    def test_output_is_still_nonconformant_but_still_returns_success_and_reports_it_honestly(self) -> None:
        """The core semantics of this action; the most load-bearing case."""
        plan, commit = self.plan_then_commit(REPAIRABLE)
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["status"], "success")

        result = commit.response["result"]
        self.assertEqual(
            result["sourceValidation"]["verdict"], "invalid", "the input was already non-conformant"
        )
        self.assertEqual(
            result["outputValidation"]["verdict"],
            "invalid",
            "the output is still non-conformant -- but that does not affect success",
        )
        self.assertIn("errorCodes", result["outputValidation"])
        self.assertTrue(result["outputValidation"]["errorCodes"], "must honestly list the error codes")
        self.assertTrue(result["baselineAvailable"])
        self.assertEqual(result["newErrorCodes"], [], "the repair must not make the verdict worse")

    def test_rejected_with_zero_output_when_the_metric_does_not_improve(self) -> None:
        plan, _ = self.plan_then_commit(UNIMPROVABLE)
        self.assertEqual(plan.exit_code, 5, plan.response)
        self.assertEqual(
            plan.response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED"
        )
        self.assertFalse((self.workspace / "output/fixed.odt").exists())

    def test_a_second_idempotent_run_fails_with_a_termination_signal(self) -> None:
        """A consequence of requiring strict improvement: this is a termination signal, not an exception."""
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

    def test_rejected_with_zero_output_on_a_preservation_violation(self) -> None:
        source_sha256 = self.stage(REPAIRABLE)
        plan = self.host.invoke(
            self.repair_request(source_sha256, "plan", sabotage=True, output="output/sab.odt")
        )
        # plan must predict commit: the preservation violation is caught already at the plan stage.
        self.assertEqual(plan.exit_code, 5, plan.response)
        self.assertEqual(
            plan.response["error"]["code"], "REPAIR_PRESERVATION_VIOLATION"
        )
        self.assertTrue(plan.response["diagnostics"], "must name which undeclared part it is")
        self.assertEqual(plan.response["diagnostics"][0]["part"], "styles.xml")
        self.assertFalse((self.workspace / "output/sab.odt").exists())

    def test_unmodified_parts_are_preserved_byte_for_byte(self) -> None:
        """The substance of the preservation obligation: not one byte outside the declared set of parts may change."""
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
                    self.assertNotEqual(digest, before[info.filename], "the declared part should have changed")
                else:
                    self.assertEqual(
                        digest, before.get(info.filename), f"{info.filename} must be preserved byte for byte"
                    )

    def test_the_source_file_itself_is_not_modified(self) -> None:
        source_sha256 = self.stage(REPAIRABLE)
        plan = self.host.invoke(self.repair_request(source_sha256, "plan"))
        self.host.invoke(
            self.repair_request(source_sha256, "commit", plan.response["result"]["planSha256"])
        )
        actual = hashlib.sha256((self.workspace / "doc.odt").read_bytes()).hexdigest()
        self.assertEqual(actual, source_sha256)

    # ---- Section membership ----

    def test_repair_rejects_production_operations(self) -> None:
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
            # The host-side request-schema validation should reject this
            # already (repairOperation's oneOf does not include it).
            self.host.invoke(request)

    def test_apply_rejects_repair_operations(self) -> None:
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
    """Needs no corpus: the shape of the capabilities."""

    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-repair-cap-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        shutil.copyfile(
            ROOT / "fixtures/styles/corpus/STYLES-ODT-STYLE-CHAIN.odt", self.workspace / "doc.odt"
        )
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_capabilities_lists_repair_separately_from_production_operations(self) -> None:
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
        self.assertFalse(production & repairs, "the two vocabularies must not intersect")
        self.assertNotIn(
            "experimental_drop_unused_paragraph_styles",
            repairs,
            "test operations must not appear in capabilities",
        )


class ProtocolTestOperationBuildTests(unittest.TestCase):
    """Needs no corpus, never skips: proves the tested binary was built with
    the `protocol-test-operation` feature.

    A past defect: a certain acceptance check's command was just
    `python3 -m unittest tests.host.test_repair -v`. When the corpus is
    unavailable, the whole `RepairActionTests` class skips, and the
    remaining `RepairCapabilityTests` sends no feature-specific operation at
    all, so an out-of-date plain binary could make that command report `OK`
    with zero exercise of the feature-gated path.

    This class sends one plan request for each of the two feature-gated
    test operations, and asserts it is **not rejected as an unknown
    operation** (not `OPERATION_UNSUPPORTED`/`PROTOCOL_INVALID_REQUEST`). A
    binary built without the feature returns `PROTOCOL_INVALID_REQUEST` for
    both — gated on the apply side in `valid_operation_request` and on the
    repair side in `parse_repair_operation`, both behind
    `cfg!(feature = "protocol-test-operation")` — so this class **fails**
    (rather than skipping) in that case. It only asserts acceptance, not any
    particular operation result on the fixture (the repair plan for
    STYLES-ODT-STYLE-CHAIN returning `REPAIR_METRIC_NOT_IMPROVED` is a property
    of the fixture, unrelated to the feature).
    """

    REJECTED_AS_UNKNOWN = ("OPERATION_UNSUPPORTED", "PROTOCOL_INVALID_REQUEST")
    BUILD_HINT = (
        "the binary was not built with the protocol-test-operation feature: "
        "run cargo build -p odf-tool --features protocol-test-operation first"
    )

    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary with the protocol-test-operation feature first")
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
        self.assertNotIn(code, self.REJECTED_AS_UNKNOWN, f"{self.BUILD_HINT} (returned {code})")

    def test_repair_side_test_operation_is_accepted_by_the_feature_build(self) -> None:
        """`experimental_drop_unused_paragraph_styles` v0: the repair-side feature-gated operation."""
        source_sha256 = self.stage_fixture("fixtures/styles/corpus/STYLES-ODT-STYLE-CHAIN.odt")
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

    def test_apply_side_test_operation_is_accepted_by_the_feature_build(self) -> None:
        """`experimental_replace_text` v0: the apply-side feature-gated operation."""
        source_sha256 = self.stage_fixture("fixtures/preservation/PRESERVATION-ODT.odt")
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
