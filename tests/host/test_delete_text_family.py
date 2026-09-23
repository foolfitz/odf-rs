# SPDX-License-Identifier: MIT OR Apache-2.0
"""Host tests for `delete_unused_automatic_styles`'s family fence.

Built entirely on self-produced fixtures, so it runs to completion without
any corpus.

Three load-bearing cases:

- `test_text_family_orphans_are_deleted_without_affecting_other_families`.
- `test_families_outside_the_fence_are_rejected`: unsupported families remain
  blocked while `table-row`, `table-column` and `table` reach the operation
  layer; the retired v15 schema still refuses `table`.
- `test_every_earlier_version_is_rejected`: every version before the current
  one, starting at v1, must be rejected by the protocol.
"""
import hashlib
import json
import os
import pathlib
import shutil
import tempfile
import unittest
import zipfile

from odf_rs_host import RustToolHost, ToolConfig
from odf_rs_host.protocol import ProtocolError
from odf_rs_host.schema import SchemaViolation, StrictSchema

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
FIXTURES = ROOT / "fixtures/repair"

TEXT_ORPHANS = "REPAIR-TEXT-ORPHANS.odt"

REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())
# delete's production version is read from the registry and **not hardcoded**
# — a hardcoded version would, after the next bump, get blocked by the
# protocol's version gate as `PROTOCOL_INVALID_REQUEST`, silently turning this
# file's family-fence tests into tests of "an old version gets rejected"
# while none of what they **claim** to test would actually run (the converge
# side carries the same note; this happened on the delete side too, the last
# time its production version was bumped).
DELETE_VERSION = next(
    entry["operationVersion"]
    for entry in REGISTRY["repairOperations"]
    if entry["name"] == "delete_unused_automatic_styles" and entry.get("production")
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def retired_schema_admits(operation: str, version: int, style_family: str) -> bool:
    """Whether the retired (`production: false`) schema of `operation` v`version`
    admits a request naming `style_family`, checked with the host's own validator."""
    (entry,) = [
        entry
        for entry in REGISTRY["repairOperations"]
        if entry["name"] == operation
        and entry["operationVersion"] == version
        and entry["production"] is False
    ]
    schema = StrictSchema(json.loads((ROOT / entry["schemaPath"]).read_text()))
    try:
        schema.validate(
            {
                "name": operation,
                "operationVersion": version,
                "target": {
                    "documentFamily": "text",
                    "scope": "document",
                    "styleFamily": style_family,
                },
                "arguments": {},
            }
        )
    except SchemaViolation:
        return False
    return True


class DeleteTextFamilyTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-delete-text-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )
        shutil.copyfile(FIXTURES / TEXT_ORPHANS, self.workspace / "doc.odt")
        self.source_sha256 = sha256((self.workspace / "doc.odt").read_bytes())

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def request(
        self,
        mode: str,
        style_family: str = "text",
        operation_version: int = DELETE_VERSION,
        plan_sha256: str | None = None,
    ) -> dict:
        value = {
            "protocolVersion": 1,
            "requestId": f"delete-text-{mode}",
            "action": "repair",
            "source": "doc.odt",
            "expectedSourceSha256": self.source_sha256,
            "output": "output/fixed.odt",
            "operations": [
                {
                    "name": "delete_unused_automatic_styles",
                    "operationVersion": operation_version,
                    "target": {
                        "documentFamily": "text",
                        "scope": "document",
                        "styleFamily": style_family,
                    },
                    "arguments": {},
                }
            ],
            "options": {"validationProfile": "strict-odf", "mode": mode},
        }
        if plan_sha256 is not None:
            value["expectedPlanSha256"] = plan_sha256
        return value

    def test_text_family_orphans_are_deleted_without_affecting_other_families(self) -> None:
        plan = self.host.invoke(self.request("plan"))
        self.assertEqual(plan.exit_code, 0, plan.response)
        operation = plan.response["result"]["operations"][0]
        self.assertEqual(operation["metric"]["name"], "unreferencedAutomaticStyles")
        self.assertEqual(operation["metric"]["before"], 5)
        self.assertEqual(operation["metric"]["after"], 0)

        commit = self.host.invoke(
            self.request("commit", plan_sha256=plan.response["result"]["planSha256"])
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["result"]["rewrittenParts"], ["content.xml"])

        with zipfile.ZipFile(self.workspace / "output/fixed.odt") as archive:
            content = archive.read("content.xml").decode()
        self.assertNotIn("TORPHAN", content, "text family orphans must be deleted")
        self.assertIn('style:name="TKEEP"', content, "a style referenced by text:span must be kept")
        self.assertIn(
            'style:name="PKEEP"', content, "the paragraph family is not this run's target and must be unaffected"
        )

    def test_paragraph_view_does_not_see_text_orphans(self) -> None:
        """The family genuinely narrows the candidate set: the same document has no defect when targeted as paragraph."""
        plan = self.host.invoke(self.request("plan", style_family="paragraph"))
        self.assertNotEqual(plan.exit_code, 0)
        self.assertEqual(plan.response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED")

    def test_families_outside_the_fence_are_rejected(self) -> None:
        with self.assertRaises(ProtocolError):
            self.host.invoke(self.request("plan", style_family="graphic"))
        # `table` joined the fence in v16; the retired v15 schema refuses it,
        # while admitting the family v15 introduced.
        operation = "delete_unused_automatic_styles"
        self.assertFalse(retired_schema_admits(operation, 15, "table"))
        self.assertTrue(retired_schema_admits(operation, 15, "table-column"))

        for family in ("table-row", "table-column", "table"):
            with self.subTest(family=family):
                inside = self.host.invoke(self.request("plan", style_family=family))
                self.assertNotEqual(inside.exit_code, 0)
                self.assertEqual(
                    inside.response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED"
                )

    def test_every_earlier_version_is_rejected(self) -> None:
        earlier = range(1, DELETE_VERSION)
        self.assertTrue(earlier, "there must be at least one earlier version")
        for version in earlier:
            with self.subTest(version=version), self.assertRaises(ProtocolError):
                self.host.invoke(self.request("plan", operation_version=version))

    def test_registry_records_exactly_the_production_version(self) -> None:
        entries = [
            entry
            for entry in REGISTRY["repairOperations"]
            if entry["name"] == "delete_unused_automatic_styles"
        ]
        current = [entry for entry in entries if entry["production"] is True]
        retired = [entry for entry in entries if entry["production"] is False]
        self.assertEqual(len(current), 1, entries)
        self.assertEqual([entry["operationVersion"] for entry in retired], [9, 11, 12, 13, 14, 15])
        (entry,) = current
        self.assertIs(entry["production"], True)
        self.assertEqual(entry["operationVersion"], DELETE_VERSION)
        self.assertEqual(entry["documentFamily"], ["text", "presentation"])
        self.assertEqual(
            entry["schemaPath"],
            f"schemas/operations/delete_unused_automatic_styles-v{DELETE_VERSION}.schema.json",
        )
        self.assertEqual(
            entry["styleFamily"],
            ["paragraph", "text", "table-cell", "table-row", "table-column", "table"],
        )
        # A name in repairOperations must not appear in either of the other two sections.
        for section in ("productionOperations", "testOperations"):
            names = {entry["name"] for entry in REGISTRY[section]}
            self.assertNotIn("delete_unused_automatic_styles", names)


if __name__ == "__main__":
    unittest.main()
