# SPDX-License-Identifier: MIT OR Apache-2.0
"""Host tests for the `table` family of the automatic-style repairs.

`converge_duplicate_automatic_styles` and `delete_unused_automatic_styles`
accept `styleFamily: "table"`. Its only rewritable carrier is
`table:table/@table:style-name`; `loext:table` stays outside the fence.

Generators name each automatic table style after its table
(`<table:table table:name="Table2" table:style-name="Table2">`). A table's
own `table:name` is not a style reference, so neither operation counts it:
convergence does not refuse the source, and deletion removes a definition
that only a table's name still spells. `table:name` on any other element,
and every other attribute, still counts. Deletion's reference scan is
family-blind, so a paragraph style named like a table is deletable too.

The witnesses are generated at run time from a pinned base document, with the
same method as `test_table_column_repair.py`. Nothing is written under
`fixtures/`. The rewrite checks are `ElementTree` walks that share no code
with `odf-core`.
"""
import copy
import hashlib
import json
import os
import pathlib
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

from odf_rs_host import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
BASE = ROOT / "fixtures/styles/corpus/STYLES-ODT-STYLE-CHAIN.odt"
REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())

OFFICE = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
STYLE = "urn:oasis:names:tc:opendocument:xmlns:style:1.0"
TABLE = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"
LOEXT = "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0"
TABLE_NAME = f"{{{TABLE}}}name"
TABLE_STYLE_NAME = f"{{{TABLE}}}style-name"
TABLE_TABLE = f"{{{TABLE}}}table"

AUTO_CLOSE = "</office:automatic-styles>"
TEXT_CLOSE = "</office:text>"

CONVERGE = "converge_duplicate_automatic_styles"
DELETE = "delete_unused_automatic_styles"
DEDUP = "delete_duplicate_automatic_style_definitions"

# The public message of the core refusal `REPAIR_REFERENCE_OUTSIDE_PROJECTION`.
OUTSIDE_PROJECTION_MESSAGE = (
    "The source uses an automatic style name in an attribute the repair cannot verify"
)


def production_version(name: str) -> int:
    """Read the live version from the registry, so a later bump does not
    silently turn these tests into "old version is rejected" tests."""
    versions = [
        entry["operationVersion"]
        for entry in REGISTRY["repairOperations"]
        if entry["name"] == name and entry.get("production")
    ]
    assert len(versions) == 1, versions
    return versions[0]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def table_style(name: str, width: str = "4in") -> str:
    return (
        f'<style:style style:name="{name}" style:family="table">'
        f'<style:table-properties style:width="{width}" table:align="left"/></style:style>'
    )


def paragraph_style(name: str) -> str:
    return (
        f'<style:style style:name="{name}" style:family="paragraph">'
        '<style:paragraph-properties fo:margin-top="0in"/></style:style>'
    )


def table(name: str, style: str | None) -> str:
    style_attribute = "" if style is None else f' table:style-name="{style}"'
    return (
        f'<table:table table:name="{name}"{style_attribute}>'
        "<table:table-column/><table:table-row>"
        "<table:table-cell><text:p>cell</text:p></table:table-cell>"
        "</table:table-row></table:table>"
    )


def extension_table(attribute: str, value: str) -> str:
    return f'<loext:table xmlns:loext="{LOEXT}" {attribute}="{value}"/>'


def build(dest: pathlib.Path, styles: str, body: str) -> None:
    """Insert `styles` and `body` into the base document, keeping every other
    entry and its ZIP metadata."""
    with zipfile.ZipFile(BASE) as source:
        content = source.read("content.xml").decode()
        assert content.count(AUTO_CLOSE) == 1
        assert content.count(TEXT_CLOSE) == 1
        content = content.replace(AUTO_CLOSE, styles + AUTO_CLOSE, 1)
        content = content.replace(TEXT_CLOSE, body + TEXT_CLOSE, 1)
        with zipfile.ZipFile(dest, "w") as out:
            for info in source.infolist():
                payload = (
                    content.encode()
                    if info.filename == "content.xml"
                    else source.read(info.filename)
                )
                out.writestr(copy.copy(info), payload)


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


def table_names(root: ET.Element) -> list[tuple[str, str]]:
    """Every `table:name`, on any element, in document order."""
    return [
        (element.tag, element.get(TABLE_NAME))
        for element in root.iter()
        if element.get(TABLE_NAME) is not None
    ]


def undefined_table_style_references(root: ET.Element) -> list[str]:
    """`table:style-name` values, on any element, that name no defined style."""
    defined = set(automatic_styles(root))
    styles = root.find(f"{{{OFFICE}}}styles")
    if styles is not None:
        defined |= {child.get(f"{{{STYLE}}}name") for child in styles}
    return [
        element.get(TABLE_STYLE_NAME)
        for element in root.iter()
        if element.get(TABLE_STYLE_NAME) is not None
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


class TableRepairTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-table-host-")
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
        style_family: str = "table",
        output: str = "output/fixed.odt",
        plan_sha256: str | None = None,
    ) -> dict:
        value = {
            "protocolVersion": 1,
            "requestId": f"table-{mode}",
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

    def plan_then_commit(
        self, operation: str, source: str, output: str, style_family: str = "table"
    ) -> dict:
        """Plan and commit; returns the plan's metric."""
        plan = self.host.invoke(
            self.request(operation, source, "plan", style_family=style_family, output=output)
        )
        self.assertEqual(plan.exit_code, 0, plan.response)
        commit = self.host.invoke(
            self.request(
                operation,
                source,
                "commit",
                style_family=style_family,
                output=output,
                plan_sha256=plan.response["result"]["planSha256"],
            )
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["result"]["rewrittenParts"], ["content.xml"])
        return plan.response["result"]["operations"][0]["metric"]

    def plan_metric(self, operation: str, source: str) -> tuple[int, int]:
        plan = self.host.invoke(self.request(operation, source, "plan"))
        self.assertEqual(plan.exit_code, 0, plan.response)
        metric = plan.response["result"]["operations"][0]["metric"]
        return metric["before"], metric["after"]

    def assert_converge_refused_outside_projection(self, source: str) -> None:
        source_bytes = (self.workspace / source).read_bytes()
        plan = self.host.invoke(self.request(CONVERGE, source, "plan"))
        self.assertNotEqual(plan.exit_code, 0)
        self.assertEqual(plan.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED")
        self.assertEqual(plan.response["error"]["message"], OUTSIDE_PROJECTION_MESSAGE)
        self.assertEqual((self.workspace / source).read_bytes(), source_bytes)

    def assert_other_entries_unchanged(self, before: pathlib.Path, after: pathlib.Path) -> None:
        with zipfile.ZipFile(before) as left, zipfile.ZipFile(after) as right:
            names = [info.filename for info in left.infolist()]
            self.assertEqual(names, [info.filename for info in right.infolist()])
            for name in names:
                if name != "content.xml":
                    self.assertEqual(left.read(name), right.read(name), name)

    def test_tables_named_after_their_styles_converge_then_delete_removes_the_orphans(self) -> None:
        # The real-world shape: every table is named after its own automatic
        # style, and the three styles differ only in name.
        styles = table_style("Table1") + table_style("Table2") + table_style("Table3")
        body = table("Table1", "Table1") + table("Table2", "Table2") + table("Table3", "Table3")
        build(self.workspace / "doc.odt", styles, body)
        source_root = content_tree(self.workspace / "doc.odt")
        names = table_names(source_root)
        self.assertEqual(
            names[-3:],
            [(TABLE_TABLE, "Table1"), (TABLE_TABLE, "Table2"), (TABLE_TABLE, "Table3")],
        )

        metric = self.plan_then_commit(CONVERGE, "doc.odt", "output/converged.odt")
        self.assertEqual(metric["name"], "nonCanonicalDuplicateStyleReferences")
        self.assertEqual((metric["before"], metric["after"]), (2, 0))
        converged = self.workspace / "output/converged.odt"
        converged_root = content_tree(converged)
        self.assertEqual(
            sorted(attribute_changes(source_root, converged_root)),
            [
                (TABLE_TABLE, TABLE_STYLE_NAME, "Table2", "Table1"),
                (TABLE_TABLE, TABLE_STYLE_NAME, "Table3", "Table1"),
            ],
            "convergence may change only the two non-canonical table:style-name values",
        )
        self.assertEqual(table_names(converged_root), names, "every table:name is left as it was")
        self.assert_other_entries_unchanged(self.workspace / "doc.odt", converged)

        (self.workspace / "step2.odt").write_bytes(converged.read_bytes())
        metric = self.plan_then_commit(DELETE, "step2.odt", "output/final.odt")
        self.assertEqual(metric["name"], "unreferencedAutomaticStyles")
        self.assertEqual((metric["before"], metric["after"]), (2, 0))
        final = self.workspace / "output/final.odt"
        final_root = content_tree(final)
        before = automatic_styles(converged_root)
        after = automatic_styles(final_root)
        self.assertEqual(sorted(set(before) - set(after)), ["Table2", "Table3"])
        self.assertIn("Table1", after)
        for name, raw in after.items():
            self.assertEqual(raw, before[name], name)
        self.assertEqual(table_names(final_root), names)
        self.assertEqual(undefined_table_style_references(final_root), [])
        self.assert_other_entries_unchanged(self.workspace / "step2.odt", final)

    def test_a_real_reference_outside_the_table_name_still_blocks_both_operations(self) -> None:
        """The other position is `loext:table/@table:style-name`: a real style
        reference the projection classifies as known and unread."""
        extension = extension_table("table:style-name", "Table2")
        styles = table_style("Table1") + table_style("Table2")
        tables = table("Table1", "Table1") + table("Table2", "Table2")

        build(self.workspace / "doc.odt", styles, tables + extension)
        self.assert_converge_refused_outside_projection("doc.odt")
        build(self.workspace / "control.odt", styles, tables)
        self.assertEqual(self.plan_metric(CONVERGE, "control.odt"), (1, 0))

        # Deletion on the converged shape, plus one true orphan.
        styles += table_style("TableOrphan", "2in")
        converged = table("Table1", "Table1") + table("Table2", "Table1")
        build(self.workspace / "step2.odt", styles, converged + extension)
        metric = self.plan_then_commit(DELETE, "step2.odt", "output/final.odt")
        self.assertEqual((metric["before"], metric["after"]), (1, 0))
        final_root = content_tree(self.workspace / "output/final.odt")
        remaining = automatic_styles(final_root)
        self.assertNotIn("TableOrphan", remaining)
        self.assertIn("Table2", remaining, "the extension table still names Table2")
        self.assertEqual(undefined_table_style_references(final_root), [])
        build(self.workspace / "step2-control.odt", styles, converged)
        self.assertEqual(self.plan_metric(DELETE, "step2-control.odt"), (2, 0))

    def test_a_table_name_on_another_element_still_counts_at_both_sites(self) -> None:
        """Only `table:table` is exempt; `loext:table/@table:name` still counts."""
        extension = extension_table("table:name", "Table2")
        styles = table_style("Table1") + table_style("Table2")
        # The OASIS tables have other names, so the extension element is the
        # only place `Table2` could be referenced from.
        tables = table("First", "Table1") + table("Second", "Table2")

        build(self.workspace / "doc.odt", styles, tables + extension)
        self.assert_converge_refused_outside_projection("doc.odt")
        build(self.workspace / "control.odt", styles, tables)
        self.assertEqual(self.plan_metric(CONVERGE, "control.odt"), (1, 0))

        styles += table_style("TableOrphan", "2in")
        converged = table("First", "Table1") + table("Second", "Table1")
        build(self.workspace / "step2.odt", styles, converged + extension)
        metric = self.plan_then_commit(DELETE, "step2.odt", "output/final.odt")
        self.assertEqual((metric["before"], metric["after"]), (1, 0))
        remaining = automatic_styles(content_tree(self.workspace / "output/final.odt"))
        self.assertNotIn("TableOrphan", remaining)
        self.assertIn("Table2", remaining)
        build(self.workspace / "step2-control.odt", styles, converged)
        self.assertEqual(self.plan_metric(DELETE, "step2-control.odt"), (2, 0))

    def test_a_paragraph_style_named_only_by_a_table_name_is_deleted(self) -> None:
        """The reference scan is family-blind, so the exemption reaches paragraphs."""
        build(
            self.workspace / "doc.odt",
            paragraph_style("TBLP-USED") + paragraph_style("Table7"),
            '<text:p text:style-name="TBLP-USED">a</text:p>' + table("Table7", None),
        )
        metric = self.plan_then_commit(
            DELETE, "doc.odt", "output/final.odt", style_family="paragraph"
        )
        before = automatic_styles(content_tree(self.workspace / "doc.odt"))
        final_root = content_tree(self.workspace / "output/final.odt")
        after = automatic_styles(final_root)
        self.assertEqual((metric["before"], metric["after"]), (1, 0))
        self.assertEqual(sorted(set(before) - set(after)), ["Table7"])
        self.assertIn("TBLP-USED", after)
        self.assertIn((TABLE_TABLE, "Table7"), table_names(final_root))

    def test_registry_declares_table_for_the_three_automatic_style_operations(self) -> None:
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
        # Definition deduplication keeps its own, narrower fence: the four
        # table families, without paragraph or text.
        (entry,) = [
            entry
            for entry in REGISTRY["repairOperations"]
            if entry["name"] == DEDUP and entry.get("production")
        ]
        self.assertEqual(
            entry["styleFamily"], ["table-cell", "table-row", "table-column", "table"]
        )


if __name__ == "__main__":
    unittest.main()
