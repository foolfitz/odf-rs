# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0097 section 2.6 table-cell converge fixtures and outcomes."""

import hashlib
import json
import os
import pathlib
import shutil
import tempfile
import unittest
import zipfile

from odf_rs_lab import RustToolHost, ToolConfig


ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(
    os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool")
)
FIXTURES = ROOT / "fixtures/p7/repair"
PREFIX = "P7-ADR0097-CELL-"
REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())


def production_version(name: str) -> int:
    versions = [
        entry["operationVersion"]
        for entry in REGISTRY["repairOperations"]
        if entry["name"] == name and entry.get("production")
    ]
    assert len(versions) == 1, versions
    return versions[0]


CONVERGE_VERSION = production_version("converge_duplicate_automatic_styles")

CLAUSE_3_MESSAGE = (
    "The source contains a conditional style map the repair cannot analyse statically"
)
CLAUSE_4_MESSAGE = (
    "The source contains a style whose parent style name matches an automatic style"
)
CLAUSE_5_MESSAGE = "The source declares an automatic style without a name"
CLAUSE_7_AND_9_MESSAGE = (
    "The source uses an automatic style name in an attribute the repair cannot verify"
)
CLAUSE_8_MESSAGE = (
    "The source reuses one automatic style name across style families"
)
CLAUSE_10_MESSAGE = (
    "The source declares the same automatic style name more than once in the target "
    "style family"
)
PROJECTION_TRANSFER_MESSAGE = (
    "The source uses a table default cell style the repair cannot verify"
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def automatic_styles(content: bytes) -> bytes:
    start = content.index(b"<office:automatic-styles>")
    closing = b"</office:automatic-styles>"
    end = content.index(closing, start) + len(closing)
    return content[start:end]


class Adr0097TableCellConvergeTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build odf-tool before running host tests")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-adr0097-host-")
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

    def request(
        self, source_sha256: str, mode: str, plan_sha256: str | None = None
    ) -> dict:
        request = {
            "protocolVersion": 1,
            "requestId": f"adr0097-{mode}",
            "action": "repair",
            "source": "doc.odt",
            "expectedSourceSha256": source_sha256,
            "output": "output/fixed.odt",
            "operations": [
                {
                    "name": "converge_duplicate_automatic_styles",
                    "operationVersion": CONVERGE_VERSION,
                    "target": {
                        "documentFamily": "text",
                        "scope": "document",
                        "styleFamily": "table-cell",
                    },
                    "arguments": {},
                }
            ],
            "options": {"validationProfile": "extended-odf", "mode": mode},
        }
        if plan_sha256 is not None:
            request["expectedPlanSha256"] = plan_sha256
        return request

    def plan(self, fixture: str):
        source_sha256 = self.stage(fixture)
        return source_sha256, self.host.invoke(self.request(source_sha256, "plan"))

    def assert_success(self, fixture: str) -> tuple[dict, dict]:
        source_sha256, plan = self.plan(fixture)
        self.assertEqual(plan.exit_code, 0, plan.response)
        metric = plan.response["result"]["operations"][0]["metric"]
        self.assertEqual(
            metric,
            {
                "name": "nonCanonicalDuplicateStyleReferences",
                "direction": "decreasing",
                "before": 2,
                "after": 0,
            },
        )
        commit = self.host.invoke(
            self.request(
                source_sha256,
                "commit",
                plan.response["result"]["planSha256"],
            )
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(
            commit.response["result"]["operations"][0]["metric"], metric
        )
        return plan.response, commit.response

    def assert_refused(self, fixture: str, message: str) -> dict:
        _, plan = self.plan(fixture)
        self.assertNotEqual(plan.exit_code, 0, plan.response)
        self.assertEqual(
            plan.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED"
        )
        self.assertEqual(plan.response["error"]["message"], message)
        self.assertEqual(plan.response.get("diagnostics", []), [])
        return plan.response

    def test_adr0097_row_1_two_groups_converge_and_preserve_definitions(self) -> None:
        fixture = PREFIX + "CONVERGE.odt"
        with zipfile.ZipFile(FIXTURES / fixture) as source:
            before = automatic_styles(source.read("content.xml"))
        self.assert_success(fixture)
        with zipfile.ZipFile(self.workspace / "output/fixed.odt") as output:
            after = automatic_styles(output.read("content.xml"))
        self.assertEqual(after, before)

    def test_adr0097_row_2_covered_cell_group_member_is_clause_7(self) -> None:
        self.assert_refused(
            PREFIX + "COVERED-IN-GROUP.odt", CLAUSE_7_AND_9_MESSAGE
        )

    def test_adr0097_row_3_covered_cell_non_group_member_converges(self) -> None:
        self.assert_success(PREFIX + "COVERED-OUTSIDE-GROUP.odt")

    def test_adr0097_row_4_cross_family_name_collision_is_clause_8(self) -> None:
        self.assert_refused(PREFIX + "FAMILY-COLLISION.odt", CLAUSE_8_MESSAGE)

    def test_adr0097_row_5a_style_map_is_clause_3(self) -> None:
        self.assert_refused(PREFIX + "STYLE-MAP.odt", CLAUSE_3_MESSAGE)

    def test_adr0097_row_5b_automatic_parent_chain_is_clause_4(self) -> None:
        self.assert_refused(PREFIX + "AUTO-CHAIN.odt", CLAUSE_4_MESSAGE)

    def test_adr0097_row_5c_missing_style_name_is_clause_5(self) -> None:
        self.assert_refused(PREFIX + "NAME-MISSING.odt", CLAUSE_5_MESSAGE)

    def test_adr0097_row_6_duplicate_canonical_name_is_clause_10(self) -> None:
        self.assert_refused(PREFIX + "DUPLICATE-NAME.odt", CLAUSE_10_MESSAGE)

    def test_adr0097_row_7_column_default_style_transfers_projection_failure(self) -> None:
        self.assert_refused(PREFIX + "COLUMN-DEFAULT.odt", PROJECTION_TRANSFER_MESSAGE)

    def test_adr0097_row_11_non_group_covered_cell_references_are_clause_9(self) -> None:
        self.assert_refused(PREFIX + "GATE-9.odt", CLAUSE_7_AND_9_MESSAGE)


if __name__ == "__main__":
    unittest.main()
