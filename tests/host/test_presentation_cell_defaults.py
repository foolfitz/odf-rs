# SPDX-License-Identifier: MIT OR Apache-2.0
"""Presentation table cell defaults in automatic-style repair."""

import hashlib
import json
import os
import pathlib
import shutil
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

from odf_rs_host import RustToolHost, ToolConfig


ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
FIXTURES = ROOT / "fixtures/repair"
PROJECTION_FIXTURES = ROOT / "fixtures/projection"
REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())

STYLE = "urn:oasis:names:tc:opendocument:xmlns:style:1.0"
TABLE = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"


def production_version(name: str) -> int:
    versions = [
        entry["operationVersion"]
        for entry in REGISTRY["repairOperations"]
        if entry["name"] == name and entry.get("production")
    ]
    assert len(versions) == 1, versions
    return versions[0]


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PresentationCellDefaultRepairTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build odf-tool before running host tests")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-presentation-default-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage(self, source: pathlib.Path) -> str:
        shutil.copyfile(source, self.workspace / "doc.odp")
        return sha256(self.workspace / "doc.odp")

    def request(
        self,
        source_sha256: str,
        operation: str,
        mode: str,
        plan_sha256: str | None = None,
    ) -> dict:
        request = {
            "protocolVersion": 1,
            "requestId": f"presentation-cell-default-{mode}",
            "action": "repair",
            "source": "doc.odp",
            "expectedSourceSha256": source_sha256,
            "output": "output/fixed.odp",
            "operations": [
                {
                    "name": operation,
                    "operationVersion": production_version(operation),
                    "target": {
                        "documentFamily": "presentation",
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

    def plan_then_commit(self, fixture: str, operation: str) -> tuple[dict, dict]:
        source_sha256 = self.stage(FIXTURES / fixture)
        plan = self.host.invoke(self.request(source_sha256, operation, "plan"))
        self.assertEqual(plan.exit_code, 0, plan.response)
        commit = self.host.invoke(
            self.request(
                source_sha256,
                operation,
                "commit",
                plan.response["result"]["planSha256"],
            )
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        return plan.response, commit.response

    def output_content(self) -> ET.Element:
        with zipfile.ZipFile(self.workspace / "output/fixed.odp") as archive:
            return ET.fromstring(archive.read("content.xml"))

    def test_converge_counts_and_rewrites_non_empty_defaults(self) -> None:
        plan, commit = self.plan_then_commit(
            "REPAIR-CELL-DEFAULT-CONVERGE.odp",
            "converge_duplicate_automatic_styles",
        )
        expected = {
            "name": "nonCanonicalDuplicateStyleReferences",
            "direction": "decreasing",
            "before": 1,
            "after": 0,
        }
        self.assertEqual(plan["result"]["operations"][0]["metric"], expected)
        self.assertEqual(commit["result"]["operations"][0]["metric"], expected)
        root = self.output_content()
        defaults = [
            element.get(f"{{{TABLE}}}default-cell-style-name")
            for element in root.iter()
            if f"{{{TABLE}}}default-cell-style-name" in element.attrib
        ]
        self.assertEqual(defaults, ["C1", "C1", ""])
        definitions = {
            element.get(f"{{{STYLE}}}name")
            for element in root.iter(f"{{{STYLE}}}style")
        }
        self.assertIn("C2", definitions, "converge must keep definitions")

    def test_delete_keeps_a_style_referenced_only_by_a_row_default(self) -> None:
        plan, commit = self.plan_then_commit(
            "REPAIR-CELL-DEFAULT-DELETE.odp",
            "delete_unused_automatic_styles",
        )
        expected = {
            "name": "unreferencedAutomaticStyles",
            "direction": "decreasing",
            "before": 1,
            "after": 0,
        }
        self.assertEqual(plan["result"]["operations"][0]["metric"], expected)
        self.assertEqual(commit["result"]["operations"][0]["metric"], expected)
        root = self.output_content()
        definitions = {
            element.get(f"{{{STYLE}}}name")
            for element in root.iter(f"{{{STYLE}}}style")
        }
        self.assertIn("Kept", definitions)
        self.assertNotIn("Orphan", definitions)

    def test_repair_transfers_the_carried_row_default_refusal(self) -> None:
        source_sha256 = self.stage(
            PROJECTION_FIXTURES / "SYN-PRESENTATION-CARRIED-ROW-DEFAULT.odp"
        )
        result = self.host.invoke(
            self.request(source_sha256, "delete_unused_automatic_styles", "plan")
        )
        self.assertNotEqual(result.exit_code, 0, result.response)
        self.assertEqual(
            result.response["error"],
            {
                "code": "REPAIR_PRECONDITION_UNSUPPORTED",
                "message": "The source has an unstyled cell after a carried row default the repair cannot verify",
                "category": "operation",
                "retryable": False,
            },
        )


if __name__ == "__main__":
    unittest.main()
