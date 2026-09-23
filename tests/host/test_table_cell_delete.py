# SPDX-License-Identifier: MIT OR Apache-2.0
"""Table-cell delete fixtures and outcomes."""

import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile

from odf_rs_host import RustToolHost, ToolConfig


ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(
    os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool")
)
FIXTURES = ROOT / "fixtures/repair"
PREFIX = "REPAIR-CELL-DELETE-"
REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())


def production_version(name: str) -> int:
    versions = [
        entry["operationVersion"]
        for entry in REGISTRY["repairOperations"]
        if entry["name"] == name and entry.get("production")
    ]
    assert len(versions) == 1, versions
    return versions[0]


DELETE_VERSION = production_version("delete_unused_automatic_styles")
CONVERGE_VERSION = production_version("converge_duplicate_automatic_styles")

METRIC_MESSAGE = "The declared repair metric did not improve"
STYLE_MAP_MESSAGE = (
    "The source contains a conditional style map the repair cannot analyse statically"
)
AUTO_CHAIN_MESSAGE = (
    "The source contains a style whose parent style name matches an automatic style"
)
NAME_MISSING_MESSAGE = "The source declares an automatic style without a name"
PROJECTION_TRANSFER_MESSAGE = (
    "The source uses a table default cell style the repair cannot verify"
)
DOCUMENT_FAMILY_MESSAGE = "The operation does not support the source document family"

STYLE_DEFINITION = re.compile(rb"<style:style\b.*?</style:style>", re.DOTALL)
STYLE_NAME = re.compile(rb'\bstyle:name="([^"]+)"')
STYLE_FAMILY = re.compile(rb'\bstyle:family="([^"]+)"')


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def archive_entries(path: pathlib.Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {info.filename: archive.read(info.filename) for info in archive.infolist()}


def automatic_style_definitions(path: pathlib.Path) -> dict[tuple[str, str], bytes]:
    content = archive_entries(path)["content.xml"]
    start = content.index(b"<office:automatic-styles>")
    end = content.index(b"</office:automatic-styles>", start)
    definitions = {}
    for raw in STYLE_DEFINITION.findall(content[start:end]):
        name = STYLE_NAME.search(raw)
        family = STYLE_FAMILY.search(raw)
        if name is None or family is None:
            continue
        key = (family.group(1).decode(), name.group(1).decode())
        assert key not in definitions, key
        definitions[key] = raw
    return definitions


class TableCellDeleteTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build odf-tool before running host tests")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-table-cell-delete-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage(self, fixture: str, target: str = "doc.odt") -> str:
        shutil.copyfile(FIXTURES / fixture, self.workspace / target)
        return sha256((self.workspace / target).read_bytes())

    def repair_request(
        self,
        source_sha256: str,
        mode: str,
        *,
        operation: str = "delete_unused_automatic_styles",
        operation_version: int = DELETE_VERSION,
        style_family: str = "table-cell",
        source: str = "doc.odt",
        output: str = "output/fixed.odt",
        plan_sha256: str | None = None,
        validation_profile: str = "extended-odf",
        odf_version: str | None = None,
    ) -> dict:
        options = {"validationProfile": validation_profile, "mode": mode}
        if odf_version is not None:
            options["odfVersion"] = odf_version
        request = {
            "protocolVersion": 1,
            "requestId": f"table-cell-delete-{mode}",
            "action": "repair",
            "source": source,
            "expectedSourceSha256": source_sha256,
            "output": output,
            "operations": [
                {
                    "name": operation,
                    "operationVersion": operation_version,
                    "target": {
                        "documentFamily": "text",
                        "scope": "document",
                        "styleFamily": style_family,
                    },
                    "arguments": {},
                }
            ],
            "options": options,
        }
        if plan_sha256 is not None:
            request["expectedPlanSha256"] = plan_sha256
        return request

    def project(self, source_sha256: str, source: str = "doc.odt") -> dict:
        result = self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "table-cell-delete-project",
                "action": "project",
                "source": source,
                "expectedSourceSha256": source_sha256,
                "options": {},
            }
        )
        self.assertEqual(result.exit_code, 0, result.response)
        return result.response

    def plan_then_commit(self, source_sha256: str, **request_options):
        plan = self.host.invoke(
            self.repair_request(source_sha256, "plan", **request_options)
        )
        self.assertEqual(plan.exit_code, 0, plan.response)
        commit = self.host.invoke(
            self.repair_request(
                source_sha256,
                "commit",
                plan_sha256=plan.response["result"]["planSha256"],
                **request_options,
            )
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        return plan.response, commit.response

    def assert_metric(self, response: dict, name: str, before: int) -> None:
        self.assertEqual(
            response["result"]["operations"][0]["metric"],
            {"name": name, "direction": "decreasing", "before": before, "after": 0},
        )

    def assert_refused(
        self, fixture: str, code: str, message: str, *, expected_exit: int = 5
    ) -> dict:
        source_sha256 = self.stage(fixture)
        result = self.host.invoke(self.repair_request(source_sha256, "plan"))
        self.assertEqual(result.exit_code, expected_exit, result.response)
        self.assertEqual(result.response["error"]["code"], code)
        self.assertEqual(result.response["error"]["message"], message)
        self.assertEqual(result.response.get("diagnostics", []), [])
        return result.response

    def assert_undeclared_parts_unchanged(
        self, before: pathlib.Path, after: pathlib.Path
    ) -> None:
        before_entries = archive_entries(before)
        after_entries = archive_entries(after)
        self.assertEqual(before_entries.keys(), after_entries.keys())
        for name, payload in before_entries.items():
            if name != "content.xml":
                self.assertEqual(after_entries[name], payload, name)

    def test_row_1_deletes_only_the_true_orphan(self) -> None:
        fixture = PREFIX + "ORPHAN.odt"
        source_sha256 = self.stage(fixture)
        source = self.workspace / "doc.odt"
        before = automatic_style_definitions(source)
        plan, commit = self.plan_then_commit(source_sha256)
        self.assert_metric(plan, "unreferencedAutomaticStyles", 1)
        self.assert_metric(commit, "unreferencedAutomaticStyles", 1)
        output = self.workspace / "output/fixed.odt"
        after = automatic_style_definitions(output)
        self.assertEqual(set(before) - set(after), {("table-cell", "CB")})
        for key, raw in after.items():
            self.assertEqual(raw, before[key], key)
        self.assert_undeclared_parts_unchanged(source, output)

    def test_row_2_covered_cell_only_reference_is_kept(self) -> None:
        self.assert_refused(
            PREFIX + "COVERED-ONLY.odt",
            "REPAIR_METRIC_NOT_IMPROVED",
            METRIC_MESSAGE,
        )

    def test_row_3_loext_cell_reference_is_kept_and_projectable(self) -> None:
        fixture = PREFIX + "LOEXT-CELL.odt"
        source_sha256 = self.stage(fixture)
        self.project(source_sha256)
        result = self.host.invoke(self.repair_request(source_sha256, "plan"))
        self.assertEqual(result.exit_code, 5, result.response)
        self.assertEqual(result.response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED")
        self.assertEqual(result.response["error"]["message"], METRIC_MESSAGE)
        self.assertEqual(result.response.get("diagnostics", []), [])

    def test_row_4_column_default_transfers_projection_failure(self) -> None:
        self.assert_refused(
            PREFIX + "COLUMN-DEFAULT.odt",
            "REPAIR_PRECONDITION_UNSUPPORTED",
            PROJECTION_TRANSFER_MESSAGE,
        )

    def test_row_5_list_token_reference_is_kept(self) -> None:
        self.assert_refused(
            PREFIX + "LIST-TOKEN.odt",
            "REPAIR_METRIC_NOT_IMPROVED",
            METRIC_MESSAGE,
        )

    def test_row_6_style_map_is_refused_after_project_succeeds(self) -> None:
        fixture = PREFIX + "STYLE-MAP.odt"
        source_sha256 = self.stage(fixture)
        self.project(source_sha256)
        result = self.host.invoke(self.repair_request(source_sha256, "plan"))
        self.assertEqual(result.exit_code, 5, result.response)
        self.assertEqual(result.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED")
        self.assertEqual(result.response["error"]["message"], STYLE_MAP_MESSAGE)
        self.assertEqual(result.response.get("diagnostics", []), [])

    def test_row_7_automatic_parent_chain_is_refused_after_project_succeeds(self) -> None:
        fixture = PREFIX + "AUTO-CHAIN.odt"
        source_sha256 = self.stage(fixture)
        self.project(source_sha256)
        result = self.host.invoke(self.repair_request(source_sha256, "plan"))
        self.assertEqual(result.exit_code, 5, result.response)
        self.assertEqual(result.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED")
        self.assertEqual(result.response["error"]["message"], AUTO_CHAIN_MESSAGE)
        self.assertEqual(result.response.get("diagnostics", []), [])

    def test_row_8_missing_name_is_refused_after_project_succeeds(self) -> None:
        fixture = PREFIX + "NAME-MISSING.odt"
        source_sha256 = self.stage(fixture)
        self.project(source_sha256)
        result = self.host.invoke(self.repair_request(source_sha256, "plan"))
        self.assertEqual(result.exit_code, 5, result.response)
        self.assertEqual(result.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED")
        self.assertEqual(result.response["error"]["message"], NAME_MISSING_MESSAGE)
        self.assertEqual(result.response.get("diagnostics", []), [])

    def test_row_9_cross_family_name_collision_is_kept(self) -> None:
        self.assert_refused(
            PREFIX + "FAMILY-COLLISION.odt",
            "REPAIR_METRIC_NOT_IMPROVED",
            METRIC_MESSAGE,
        )

    def test_row_10_converge_then_delete_pipeline(self) -> None:
        source_sha256 = self.stage("REPAIR-CELL-CONVERGE-CONVERGE.odt")
        converge_plan, converge_commit = self.plan_then_commit(
            source_sha256,
            operation="converge_duplicate_automatic_styles",
            operation_version=CONVERGE_VERSION,
            output="output/converged.odt",
        )
        self.assert_metric(
            converge_plan, "nonCanonicalDuplicateStyleReferences", 2
        )
        self.assert_metric(
            converge_commit, "nonCanonicalDuplicateStyleReferences", 2
        )
        converged = self.workspace / "output/converged.odt"
        shutil.copyfile(converged, self.workspace / "step2.odt")
        self.assertEqual(converged.read_bytes(), (self.workspace / "step2.odt").read_bytes())
        step2_sha256 = sha256((self.workspace / "step2.odt").read_bytes())
        before = automatic_style_definitions(self.workspace / "step2.odt")
        delete_plan, delete_commit = self.plan_then_commit(
            step2_sha256,
            source="step2.odt",
            output="output/final.odt",
        )
        self.assert_metric(delete_plan, "unreferencedAutomaticStyles", 2)
        self.assert_metric(delete_commit, "unreferencedAutomaticStyles", 2)
        final = self.workspace / "output/final.odt"
        after = automatic_style_definitions(final)
        before_cells = {key: raw for key, raw in before.items() if key[0] == "table-cell"}
        after_cells = {key: raw for key, raw in after.items() if key[0] == "table-cell"}
        self.assertEqual(len(before_cells), 4)
        self.assertEqual(len(after_cells), 2)
        self.assertEqual(len(set(before_cells) - set(after_cells)), 2)
        for key, raw in after_cells.items():
            self.assertEqual(raw, before_cells[key], key)
        self.assert_undeclared_parts_unchanged(self.workspace / "step2.odt", final)

    def test_row_12_outside_families_are_protocol_refusals(self) -> None:
        source_sha256 = self.stage(PREFIX + "ORPHAN.odt")
        # `table` joined the fence in v16 and now reaches the operation layer:
        # the fixture's only table style is in use.
        inside = self.host.invoke(
            self.repair_request(source_sha256, "plan", style_family="table")
        )
        self.assertNotEqual(inside.exit_code, 0)
        self.assertEqual(inside.response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED")
        for family in ("graphic",):
            with self.subTest(family=family):
                request = self.repair_request(
                    source_sha256, "plan", style_family=family
                )
                completed = subprocess.run(
                    [
                        os.fspath(BINARY.resolve()),
                        "protocol",
                        "--workspace",
                        os.fspath(self.workspace),
                        "--assets",
                        os.fspath(ROOT.resolve()),
                    ],
                    input=json.dumps(
                        request, ensure_ascii=False, separators=(",", ":")
                    ).encode(),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=self.workspace,
                    env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
                    timeout=75,
                    check=False,
                )
                response = json.loads(completed.stdout)
                self.assertEqual(completed.returncode, 2, response)
                self.assertEqual(response["error"]["code"], "PROTOCOL_INVALID_REQUEST")
                self.assertEqual(
                    response["error"]["message"],
                    "Request does not match protocol schema",
                )
                self.assertEqual(response.get("diagnostics", []), [])

    def test_row_13_no_cell_definitions_has_no_improvement(self) -> None:
        self.assert_refused(
            PREFIX + "NO-CELL-DEFINITIONS.odt",
            "REPAIR_METRIC_NOT_IMPROVED",
            METRIC_MESSAGE,
        )

    def test_row_17_spreadsheet_body_is_document_family_mismatch(self) -> None:
        self.assert_refused(
            PREFIX + "SPREADSHEET.odt",
            "OPERATION_DOCUMENT_FAMILY_MISMATCH",
            DOCUMENT_FAMILY_MESSAGE,
        )


if __name__ == "__main__":
    unittest.main()
