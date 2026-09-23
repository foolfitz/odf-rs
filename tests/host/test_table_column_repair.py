# SPDX-License-Identifier: MIT OR Apache-2.0
"""Host tests for the `table-column` family of the automatic-style repairs.

`converge_duplicate_automatic_styles` and `delete_unused_automatic_styles`
accept `styleFamily: "table-column"`. Its only rewritable carrier is
`table:table-column/@table:style-name`; `loext:table-column` stays outside
the fence. `graphic` stays refused by both operations, the versions that
introduced `table-column` (converge v20, delete v15) refused `table` too, and
`delete_duplicate_automatic_style_definitions` accepts `table-column` from v2
on, while its retired v1 schema refused it.

The witnesses are generated at run time from a pinned base document, with the
same method as `test_repair_rename_pairs.py`: copy every entry and its ZIP
metadata, and replace only `content.xml`. Nothing is written under
`fixtures/`.

The check that convergence rewrote only the column carriers is an
`ElementTree` walk over the source and output trees; it shares no code with
`odf-core`.
"""
import copy
import hashlib
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

from odf_rs_host import RustToolHost, ToolConfig
from odf_rs_host.protocol import ProtocolError
from odf_rs_host.schema import SchemaViolation, StrictSchema

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
BASE = ROOT / "fixtures/styles/corpus/STYLES-ODT-STYLE-CHAIN.odt"
REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())

OFFICE = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
STYLE = "urn:oasis:names:tc:opendocument:xmlns:style:1.0"
TABLE = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"
LOEXT = "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0"
TABLE_STYLE_NAME = f"{{{TABLE}}}style-name"
TABLE_COLUMN = f"{{{TABLE}}}table-column"

AUTO_CLOSE = "</office:automatic-styles>"
TEXT_CLOSE = "</office:text>"

CONVERGE = "converge_duplicate_automatic_styles"
DELETE = "delete_unused_automatic_styles"
DEDUP = "delete_duplicate_automatic_style_definitions"

OUTSIDE_PROJECTION_MESSAGE = (
    "The source uses an automatic style name in an attribute the repair cannot verify"
)


def production_version(name: str) -> int:
    """Read the live version from the registry; a hardcoded one would silently
    turn every test here into an "old version is rejected" test after a bump."""
    versions = [
        entry["operationVersion"]
        for entry in REGISTRY["repairOperations"]
        if entry["name"] == name and entry.get("production")
    ]
    assert len(versions) == 1, versions
    return versions[0]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def column_style(name: str, width: str) -> str:
    return (
        f'<style:style style:name="{name}" style:family="table-column">'
        f'<style:table-column-properties style:column-width="{width}"/></style:style>'
    )


def build(dest: pathlib.Path, styles: str, columns: str, cells: int) -> None:
    """Insert `styles` and a one-row table with `columns` into the base document."""
    row = "".join(
        f"<table:table-cell><text:p>{index}</text:p></table:table-cell>"
        for index in range(cells)
    )
    table = (
        '<table:table table:name="ColumnWitness">'
        + columns
        + "<table:table-row>"
        + row
        + "</table:table-row></table:table>"
    )
    with zipfile.ZipFile(BASE) as source:
        content = source.read("content.xml").decode()
        assert content.count(AUTO_CLOSE) == 1
        assert content.count(TEXT_CLOSE) == 1
        content = content.replace(AUTO_CLOSE, styles + AUTO_CLOSE, 1)
        content = content.replace(TEXT_CLOSE, table + TEXT_CLOSE, 1)
        with zipfile.ZipFile(dest, "w") as out:
            for info in source.infolist():
                payload = (
                    content.encode()
                    if info.filename == "content.xml"
                    else source.read(info.filename)
                )
                out.writestr(copy.copy(info), payload)


def build_duplicate_columns(dest: pathlib.Path) -> None:
    """`COLW-A`, `COLW-B`, and `COLW-D` differ only in name; `COLW-C` does not.

    `COLW-B`'s column is repeated, so it is one carrier for three columns.
    """
    styles = (
        column_style("COLW-A", "1in")
        + column_style("COLW-B", "1in")
        + column_style("COLW-C", "2in")
        + column_style("COLW-D", "1in")
    )
    columns = (
        '<table:table-column table:style-name="COLW-A"/>'
        '<table:table-column table:style-name="COLW-B" table:number-columns-repeated="3"/>'
        '<table:table-column table:style-name="COLW-C"/>'
        '<table:table-column table:style-name="COLW-D"/>'
    )
    build(dest, styles, columns, cells=6)


def build_extension_column(dest: pathlib.Path) -> None:
    """`COLX-B` is a non-canonical duplicate that a `loext:table-column` also names."""
    styles = (
        column_style("COLX-A", "1in")
        + column_style("COLX-B", "1in")
        + column_style("COLX-ORPHAN", "3in")
    )
    columns = (
        '<table:table-column table:style-name="COLX-A"/>'
        '<table:table-column table:style-name="COLX-B"/>'
        f'<loext:table-column xmlns:loext="{LOEXT}" table:style-name="COLX-B"/>'
    )
    build(dest, styles, columns, cells=2)


def content_tree(path: pathlib.Path) -> ET.Element:
    with zipfile.ZipFile(path) as archive:
        return ET.fromstring(archive.read("content.xml"))


def automatic_styles(root: ET.Element) -> dict[str, bytes]:
    holder = root.find(f"{{{OFFICE}}}automatic-styles")
    assert holder is not None
    return {
        child.get(f"{{{STYLE}}}name"): ET.tostring(child)
        for child in holder
        if child.tag == f"{{{STYLE}}}style"
    }


def undefined_column_references(root: ET.Element) -> list[str]:
    """Column elements of any namespace whose `table:style-name` names no defined style."""
    defined = set(automatic_styles(root))
    return [
        element.get(TABLE_STYLE_NAME)
        for element in root.iter()
        if element.tag.endswith("}table-column")
        and element.get(TABLE_STYLE_NAME) is not None
        and element.get(TABLE_STYLE_NAME) not in defined
    ]


def attribute_changes(before: ET.Element, after: ET.Element) -> list[tuple[str, str, str, str]]:
    """Every attribute difference between two trees of identical shape, as
    `(element tag, attribute, old, new)`; any shape difference fails."""
    before_nodes = list(before.iter())
    after_nodes = list(after.iter())
    assert len(before_nodes) == len(after_nodes), "the element count changed"
    changes = []
    for old, new in zip(before_nodes, after_nodes):
        assert old.tag == new.tag, (old.tag, new.tag)
        assert (old.text, old.tail) == (new.text, new.tail), old.tag
        assert set(old.attrib) == set(new.attrib), old.tag
        for key, value in old.attrib.items():
            if new.attrib[key] != value:
                changes.append((old.tag, key, value, new.attrib[key]))
    return changes


class TableColumnRepairTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-table-column-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def request(
        self,
        operation: str,
        source: str,
        mode: str,
        style_family: str = "table-column",
        output: str = "output/fixed.odt",
        plan_sha256: str | None = None,
    ) -> dict:
        value = {
            "protocolVersion": 1,
            "requestId": f"table-column-{mode}",
            "action": "repair",
            "source": source,
            "expectedSourceSha256": sha256((self.workspace / source).read_bytes()),
            "output": output,
            "operations": [
                {
                    "name": operation,
                    "operationVersion": production_version(operation),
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

    def plan_then_commit(self, operation: str, source: str, output: str):
        plan = self.host.invoke(self.request(operation, source, "plan", output=output))
        self.assertEqual(plan.exit_code, 0, plan.response)
        commit = self.host.invoke(
            self.request(
                operation,
                source,
                "commit",
                output=output,
                plan_sha256=plan.response["result"]["planSha256"],
            )
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["result"]["rewrittenParts"], ["content.xml"])
        return plan, commit

    def tool_response(self, request: dict) -> tuple[int, dict]:
        """Send a request straight to the tool, bypassing the host's own schema check."""
        completed = subprocess.run(
            [
                os.fspath(BINARY.resolve()),
                "protocol",
                "--workspace",
                os.fspath(self.workspace),
                "--assets",
                os.fspath(ROOT.resolve()),
            ],
            input=json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.workspace,
            env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
            timeout=75,
            check=False,
        )
        return completed.returncode, json.loads(completed.stdout)

    def assert_other_entries_unchanged(self, before: pathlib.Path, after: pathlib.Path) -> None:
        with zipfile.ZipFile(before) as left, zipfile.ZipFile(after) as right:
            names = [info.filename for info in left.infolist()]
            self.assertEqual(names, [info.filename for info in right.infolist()])
            for name in names:
                if name != "content.xml":
                    self.assertEqual(left.read(name), right.read(name), name)

    def test_converge_rewrites_only_column_carriers_then_delete_removes_the_orphans(self) -> None:
        build_duplicate_columns(self.workspace / "doc.odt")
        source_root = content_tree(self.workspace / "doc.odt")

        plan, _ = self.plan_then_commit(CONVERGE, "doc.odt", "output/converged.odt")
        metric = plan.response["result"]["operations"][0]["metric"]
        self.assertEqual(metric["name"], "nonCanonicalDuplicateStyleReferences")
        self.assertEqual((metric["before"], metric["after"]), (2, 0))
        converged = self.workspace / "output/converged.odt"
        converged_root = content_tree(converged)
        self.assertEqual(
            sorted(attribute_changes(source_root, converged_root)),
            [
                (TABLE_COLUMN, TABLE_STYLE_NAME, "COLW-B", "COLW-A"),
                (TABLE_COLUMN, TABLE_STYLE_NAME, "COLW-D", "COLW-A"),
            ],
            "convergence may change only the two non-canonical column carriers",
        )
        self.assert_other_entries_unchanged(self.workspace / "doc.odt", converged)

        (self.workspace / "step2.odt").write_bytes(converged.read_bytes())
        plan, _ = self.plan_then_commit(DELETE, "step2.odt", "output/final.odt")
        metric = plan.response["result"]["operations"][0]["metric"]
        self.assertEqual(metric["name"], "unreferencedAutomaticStyles")
        self.assertEqual((metric["before"], metric["after"]), (2, 0))
        final = self.workspace / "output/final.odt"
        final_root = content_tree(final)
        before = automatic_styles(converged_root)
        after = automatic_styles(final_root)
        self.assertEqual(sorted(set(before) - set(after)), ["COLW-B", "COLW-D"])
        self.assertIn("COLW-A", after)
        self.assertIn("COLW-C", after)
        for name, raw in after.items():
            self.assertEqual(raw, before[name], name)
        self.assertEqual(undefined_column_references(final_root), [])
        self.assert_other_entries_unchanged(self.workspace / "step2.odt", final)

    def test_extension_column_naming_a_duplicate_member_never_ends_up_dangling(self) -> None:
        build_extension_column(self.workspace / "doc.odt")
        source_bytes = (self.workspace / "doc.odt").read_bytes()
        self.assertEqual(undefined_column_references(content_tree(self.workspace / "doc.odt")), [])

        # Convergence refuses the source: a group member is named from a
        # position the projection cannot read.
        plan = self.host.invoke(self.request(CONVERGE, "doc.odt", "plan"))
        self.assertNotEqual(plan.exit_code, 0)
        self.assertEqual(plan.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED")
        self.assertEqual(plan.response["error"]["message"], OUTSIDE_PROJECTION_MESSAGE)
        self.assertEqual((self.workspace / "doc.odt").read_bytes(), source_bytes)

        # Deletion then runs on the unchanged document and removes only the
        # true orphan: the extension column still names `COLX-B`.
        plan, _ = self.plan_then_commit(DELETE, "doc.odt", "output/final.odt")
        metric = plan.response["result"]["operations"][0]["metric"]
        self.assertEqual((metric["before"], metric["after"]), (1, 0))
        final_root = content_tree(self.workspace / "output/final.odt")
        self.assertEqual(undefined_column_references(final_root), [])
        remaining = automatic_styles(final_root)
        self.assertNotIn("COLX-ORPHAN", remaining)
        self.assertIn("COLX-B", remaining)
        self.assertEqual(
            [element.get(TABLE_STYLE_NAME) for element in final_root.iter(f"{{{LOEXT}}}table-column")],
            ["COLX-B"],
        )

    def test_graphic_stays_refused_and_the_column_versions_refused_table(self) -> None:
        build_duplicate_columns(self.workspace / "doc.odt")
        for operation in (CONVERGE, DELETE):
            with self.subTest(operation=operation, layer="host schema"):
                with self.assertRaises(ProtocolError):
                    self.host.invoke(self.request(operation, "doc.odt", "plan", style_family="graphic"))
            with self.subTest(operation=operation, layer="tool"):
                code, response = self.tool_response(
                    self.request(operation, "doc.odt", "plan", style_family="graphic")
                )
                self.assertEqual(code, 2, response)
                self.assertEqual(response["error"]["code"], "PROTOCOL_INVALID_REQUEST")
        # The retired schemas of the versions that introduced `table-column`
        # admit it and refuse `table`, which joined one version later.
        for operation, version in ((CONVERGE, 20), (DELETE, 15)):
            (entry,) = [
                entry
                for entry in REGISTRY["repairOperations"]
                if entry["name"] == operation
                and entry["operationVersion"] == version
                and entry["production"] is False
            ]
            schema = StrictSchema(json.loads((ROOT / entry["schemaPath"]).read_text()))
            for family, admitted in (("table-column", True), ("table", False)):
                with self.subTest(operation=operation, version=version, family=family):
                    value = {
                        "name": operation,
                        "operationVersion": version,
                        "target": {
                            "documentFamily": "text",
                            "scope": "document",
                            "styleFamily": family,
                        },
                        "arguments": {},
                    }
                    if admitted:
                        schema.validate(value)
                    else:
                        with self.assertRaises(SchemaViolation):
                            schema.validate(value)

    def test_definition_deduplication_accepts_table_column_from_v2_only(self) -> None:
        build_duplicate_columns(self.workspace / "doc.odt")
        # The current version dispatches the request to the operation. This
        # witness defines no name twice, so the operation itself answers that
        # nothing improved; a fence refusal would be PROTOCOL_INVALID_REQUEST.
        code, response = self.tool_response(self.request(DEDUP, "doc.odt", "plan"))
        self.assertEqual(response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED", (code, response))
        (entry,) = [
            entry
            for entry in REGISTRY["repairOperations"]
            if entry["name"] == DEDUP and entry.get("production")
        ]
        self.assertEqual(entry["operationVersion"], 2)
        self.assertEqual(
            entry["styleFamily"], ["table-cell", "table-row", "table-column", "table"]
        )

        # The retired v1 schema refused `table-column`, and the tool rejects v1.
        (retired,) = [
            entry
            for entry in REGISTRY["repairOperations"]
            if entry["name"] == DEDUP
            and entry["operationVersion"] == 1
            and entry["production"] is False
        ]
        schema = StrictSchema(json.loads((ROOT / retired["schemaPath"]).read_text()))
        for family, admitted in (("table-cell", True), ("table-column", False)):
            with self.subTest(version=1, family=family):
                value = {
                    "name": DEDUP,
                    "operationVersion": 1,
                    "target": {
                        "documentFamily": "text",
                        "scope": "document",
                        "styleFamily": family,
                    },
                    "arguments": {},
                }
                if admitted:
                    schema.validate(value)
                else:
                    with self.assertRaises(SchemaViolation):
                        schema.validate(value)
        request = self.request(DEDUP, "doc.odt", "plan")
        request["operations"][0]["operationVersion"] = 1
        code, response = self.tool_response(request)
        self.assertEqual(code, 2, response)
        self.assertEqual(response["error"]["code"], "PROTOCOL_INVALID_REQUEST")

    def test_registry_declares_table_column_for_both_operations_only(self) -> None:
        for operation in (CONVERGE, DELETE):
            (entry,) = [
                entry
                for entry in REGISTRY["repairOperations"]
                if entry["name"] == operation and entry.get("production")
            ]
            self.assertEqual(
                entry["styleFamily"],
                ["paragraph", "text", "table-cell", "table-row", "table-column", "table"],
            )


if __name__ == "__main__":
    unittest.main()
