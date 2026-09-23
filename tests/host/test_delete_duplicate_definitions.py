# SPDX-License-Identifier: MIT OR Apache-2.0
"""Protocol coverage for delete_duplicate_automatic_style_definitions.

The live version is read from the registry. The table-column and table
witnesses also run convergence, which refuses a source while a name it would
rewrite is doubly defined and succeeds once the surplus copy is gone.
"""

import hashlib
import io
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
BINARY = ROOT / "target/debug/odf-tool"
REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())
OPERATION = "delete_duplicate_automatic_style_definitions"
CONVERGE = "converge_duplicate_automatic_styles"

OFFICE = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
STYLE = "urn:oasis:names:tc:opendocument:xmlns:style:1.0"
TEXT = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
TABLE = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"
FO = "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"

DIVERGENT_MESSAGE = (
    "The source declares the same automatic style name more than once in the "
    "target style family with definitions that differ"
)
OUTSIDE_VIEW_MESSAGE = (
    "The source defines a duplicated automatic style name outside the container "
    "the repair inspects"
)
FAMILY_COLLISION_MESSAGE = (
    "The source reuses one automatic style name across style families"
)
NAMELESS_MESSAGE = "The source declares an automatic style without a name"
# Convergence's refusal of a name it would rewrite that is defined twice.
DOUBLY_DEFINED_MESSAGE = (
    "The source declares the same automatic style name more than once in the "
    "target style family"
)


def production_version(name: str) -> int:
    versions = [
        entry["operationVersion"]
        for entry in REGISTRY["repairOperations"]
        if entry["name"] == name and entry.get("production")
    ]
    assert len(versions) == 1, versions
    return versions[0]


VERSION = production_version(OPERATION)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cell(name: str, padding: str) -> str:
    return (
        f'<style:style style:name="{name}" style:family="table-cell">'
        f'<style:table-cell-properties fo:padding="{padding}"/></style:style>'
    )


def row(name: str, height: str) -> str:
    return (
        f'<style:style style:name="{name}" style:family="table-row">'
        f'<style:table-row-properties style:row-height="{height}"/></style:style>'
    )


def column(name: str, width: str) -> str:
    return (
        f'<style:style style:name="{name}" style:family="table-column">'
        f'<style:table-column-properties style:column-width="{width}"/></style:style>'
    )


def table_style(name: str, width: str) -> str:
    return (
        f'<style:style style:name="{name}" style:family="table">'
        f'<style:table-properties style:width="{width}"/></style:style>'
    )


CELL_BODY = (
    '<table:table table:name="T1"><table:table-row>'
    '<table:table-cell table:style-name="A"><text:p>a</text:p></table:table-cell>'
    '<table:table-cell table:style-name="B"><text:p>b</text:p></table:table-cell>'
    "</table:table-row></table:table>"
)
ROW_BODY = (
    '<table:table table:name="T1">'
    '<table:table-row table:style-name="R1">'
    "<table:table-cell><text:p>x</text:p></table:table-cell>"
    "</table:table-row></table:table>"
)
# `COLD-A`'s only user is a column repeated three times.
COLUMN_BODY = (
    '<table:table table:name="ColumnWitness">'
    '<table:table-column table:style-name="COLD-A" table:number-columns-repeated="3"/>'
    '<table:table-column table:style-name="COLD-B"/>'
    "<table:table-row>"
    + "".join(
        f"<table:table-cell><text:p>{index}</text:p></table:table-cell>"
        for index in range(4)
    )
    + "</table:table-row></table:table>"
)
# The generator shape: each table is named after its automatic style.
TABLE_BODY = "".join(
    f'<table:table table:name="{name}" table:style-name="{name}">'
    "<table:table-column/><table:table-row>"
    "<table:table-cell><text:p>x</text:p></table:table-cell>"
    "</table:table-row></table:table>"
    for name in ("TABD-A", "TABD-B")
)
VIEW = cell("A", "0.1cm") + cell("B", "0.2cm") + cell("A", "0.1cm")
# `-A` is defined twice identically, with `-B` (identical apart from its name)
# between the copies.
COLUMN_VIEW = column("COLD-A", "1in") + column("COLD-B", "1in") + column("COLD-A", "1in")
TABLE_VIEW = (
    table_style("TABD-A", "4in") + table_style("TABD-B", "4in") + table_style("TABD-A", "4in")
)


def content_xml(first: str, second: str = "", body: str = CELL_BODY) -> bytes:
    if second:
        second = f"<office:automatic-styles>{second}</office:automatic-styles>"
    return (
        f'<office:document-content xmlns:office="{OFFICE}" xmlns:style="{STYLE}"'
        f' xmlns:text="{TEXT}" xmlns:table="{TABLE}" xmlns:fo="{FO}"'
        ' office:version="1.4">'
        f"<office:automatic-styles>{first}</office:automatic-styles>{second}"
        f"<office:body><office:text>{body}</office:text></office:body>"
        "</office:document-content>"
    ).encode()


def styles_xml(automatic: str = "") -> bytes:
    return (
        f'<office:document-styles xmlns:office="{OFFICE}" xmlns:style="{STYLE}"'
        f' xmlns:fo="{FO}" office:version="1.4">'
        f"<office:automatic-styles>{automatic}</office:automatic-styles>"
        "<office:styles/></office:document-styles>"
    ).encode()


def package_bytes(content: bytes, styles: bytes | None = None) -> bytes:
    parts = {
        "content.xml": content,
        "styles.xml": styles or styles_xml(),
        "settings.xml": (
            f'<office:document-settings xmlns:office="{OFFICE}" office:version="1.4">'
            "<office:settings/></office:document-settings>"
        ).encode(),
        "meta.xml": (
            f'<office:document-meta xmlns:office="{OFFICE}" office:version="1.4">'
            "<office:meta/></office:document-meta>"
        ).encode(),
    }
    manifest_entries = "".join(
        '<manifest:file-entry manifest:full-path="{}" manifest:media-type="text/xml"/>'
        .format(name)
        for name in parts
    )
    manifest = (
        '<manifest:manifest '
        'xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" '
        'manifest:version="1.4">'
        '<manifest:file-entry manifest:full-path="/" '
        'manifest:media-type="application/vnd.oasis.opendocument.text"/>'
        f"{manifest_entries}</manifest:manifest>"
    ).encode()

    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr(
            "mimetype",
            b"application/vnd.oasis.opendocument.text",
            compress_type=zipfile.ZIP_STORED,
        )
        for name, data in (*parts.items(), ("META-INF/manifest.xml", manifest)):
            archive.writestr(name, data, compress_type=zipfile.ZIP_DEFLATED)
    return stream.getvalue()


TABLE_STYLE_NAME = f"{{{TABLE}}}style-name"
TABLE_COLUMNS_REPEATED = f"{{{TABLE}}}number-columns-repeated"


def content_tree(path: pathlib.Path) -> ET.Element:
    with zipfile.ZipFile(path) as archive:
        return ET.fromstring(archive.read("content.xml"))


def automatic_style_list(path: pathlib.Path) -> list[tuple[str, bytes]]:
    """The first automatic-style container's styles, in document order, with
    repeated names kept."""
    holder = content_tree(path).find(f"{{{OFFICE}}}automatic-styles")
    assert holder is not None
    return [
        (child.get(f"{{{STYLE}}}name"), ET.tostring(child))
        for child in holder
        if child.tag == f"{{{STYLE}}}style"
    ]


def body_bytes(path: pathlib.Path) -> bytes:
    body = content_tree(path).find(f"{{{OFFICE}}}body")
    assert body is not None
    return ET.tostring(body)


class DeleteDuplicateDefinitionsHostTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_file():
            self.fail("build odf-tool with the protocol-test-operation feature first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-dedup-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage(self, content: bytes, styles: bytes | None = None) -> str:
        data = package_bytes(content, styles)
        (self.workspace / "doc.odt").write_bytes(data)
        return sha256(data)

    def request(
        self,
        digest: str,
        mode: str,
        *,
        style_family: str = "table-cell",
        output: str = "output/fixed.odt",
        plan_sha256: str | None = None,
        operation: str = OPERATION,
        source: str = "doc.odt",
    ) -> dict:
        request = {
            "protocolVersion": 1,
            "requestId": f"dedup-{mode}",
            "action": "repair",
            "source": source,
            "expectedSourceSha256": digest,
            "output": output,
            "operations": [{
                "name": operation,
                "operationVersion": production_version(operation),
                "target": {
                    "documentFamily": "text",
                    "scope": "document",
                    "styleFamily": style_family,
                },
                "arguments": {},
            }],
            "options": {"validationProfile": "strict-odf", "mode": mode},
        }
        if plan_sha256 is not None:
            request["expectedPlanSha256"] = plan_sha256
        return request

    def invoke(self, request: dict):
        try:
            return self.host.invoke(request)
        except Exception as error:
            self.fail(f"{OPERATION} v{VERSION} must be dispatchable: {error}")

    def plan_commit(self, digest: str, *, style_family: str = "table-cell", **routing):
        """Plan and commit; `routing` may name another operation, source, or output."""
        plan = self.invoke(self.request(digest, "plan", style_family=style_family, **routing))
        self.assertEqual(plan.exit_code, 0, plan.response)
        commit = self.invoke(self.request(
            digest,
            "commit",
            style_family=style_family,
            plan_sha256=plan.response["result"]["planSha256"],
            **routing,
        ))
        self.assertEqual(commit.exit_code, 0, commit.response)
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

    def repaired_content(self) -> str:
        with zipfile.ZipFile(self.workspace / "output/fixed.odt") as archive:
            return archive.read("content.xml").decode()

    def test_registry_schema_and_capabilities_agree(self) -> None:
        entry = next(
            item for item in REGISTRY["repairOperations"]
            if item["name"] == OPERATION and item.get("production")
        )
        schema_bytes = (ROOT / entry["schemaPath"]).read_bytes()
        self.assertEqual(entry["schemaSha256"], sha256(schema_bytes))
        self.assertEqual(
            entry["styleFamily"], ["table-cell", "table-row", "table-column", "table"]
        )
        self.assertEqual(entry["metricName"], "redundantIdenticalStyleDefinitions")
        self.assertEqual(entry["declaredParts"], ["content.xml"])

        digest = self.stage(content_xml(VIEW))
        result = self.invoke({
            "protocolVersion": 1,
            "requestId": "dedup-capability",
            "action": "inspect",
            "source": "doc.odt",
            "expectedSourceSha256": digest,
            "options": {},
        })
        advertised = {
            (item["name"], item["operationVersion"])
            for item in result.response["result"]["capabilities"]["repairOperations"]
        }
        self.assertIn((OPERATION, VERSION), advertised)

    def test_metric_drops_and_first_copy_survives(self) -> None:
        digest = self.stage(content_xml(VIEW))
        plan, _ = self.plan_commit(digest)
        metric = plan.response["result"]["operations"][0]["metric"]
        self.assertEqual(metric["name"], "redundantIdenticalStyleDefinitions")
        self.assertEqual((metric["before"], metric["after"]), (1, 0))
        content = self.repaired_content()
        self.assertEqual(content.count('style:name="A"'), 1)
        self.assertLess(content.index('style:name="A"'), content.index('style:name="B"'))
        self.assertEqual(content.count('table:style-name="A"'), 1)
        self.assertEqual(content.count('table:style-name="B"'), 1)

    def test_table_row_is_inside_the_fence(self) -> None:
        view = row("R1", "0.4cm") + row("R2", "0.6cm") + row("R1", "0.4cm")
        digest = self.stage(content_xml(view, body=ROW_BODY))
        plan, _ = self.plan_commit(digest, style_family="table-row")
        metric = plan.response["result"]["operations"][0]["metric"]
        self.assertEqual((metric["before"], metric["after"]), (1, 0))

    def test_other_families_are_outside_the_schema_fence(self) -> None:
        digest = self.stage(content_xml(VIEW))
        for family in ("paragraph", "text", "graphic"):
            with self.subTest(family=family, layer="host schema"):
                with self.assertRaises(ProtocolError):
                    self.host.invoke(self.request(digest, "plan", style_family=family))
            with self.subTest(family=family, layer="tool"):
                code, response = self.tool_response(
                    self.request(digest, "plan", style_family=family)
                )
                self.assertEqual(code, 2, response)
                self.assertEqual(response["error"]["code"], "PROTOCOL_INVALID_REQUEST")
        # The retired v1 schema admitted only the first two table families.
        (retired,) = [
            entry
            for entry in REGISTRY["repairOperations"]
            if entry["name"] == OPERATION
            and entry["operationVersion"] == 1
            and entry["production"] is False
        ]
        schema = StrictSchema(json.loads((ROOT / retired["schemaPath"]).read_text()))
        for family, admitted in (
            ("table-cell", True),
            ("table-row", True),
            ("table-column", False),
            ("table", False),
        ):
            with self.subTest(version=1, family=family):
                value = {
                    "name": OPERATION,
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

    def assert_refused(
        self, digest: str, message: str, *, style_family: str = "table-cell"
    ) -> None:
        result = self.invoke(self.request(digest, "plan", style_family=style_family))
        self.assertEqual(result.exit_code, 5, result.response)
        self.assertEqual(
            result.response["error"]["code"],
            "REPAIR_PRECONDITION_UNSUPPORTED",
        )
        self.assertEqual(result.response["error"]["message"], message)
        self.assertFalse((self.workspace / "output/fixed.odt").exists())

    def deduplicate_then_converge(self, family: str, view: str, body: str, doubled: str):
        """Run the new-family witness and return the converged content tree.

        Convergence refuses the source while `doubled` is defined twice.
        Deduplication then removes exactly the second copy and leaves the body,
        and so every reference, unchanged. Convergence succeeds on its output.
        """
        digest = self.stage(content_xml(view, body=body))
        source = self.workspace / "doc.odt"

        refused = self.invoke(
            self.request(digest, "plan", style_family=family, operation=CONVERGE)
        )
        self.assertEqual(refused.exit_code, 5, refused.response)
        self.assertEqual(refused.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED")
        self.assertEqual(refused.response["error"]["message"], DOUBLY_DEFINED_MESSAGE)

        plan, _ = self.plan_commit(digest, style_family=family)
        metric = plan.response["result"]["operations"][0]["metric"]
        self.assertEqual(metric["name"], "redundantIdenticalStyleDefinitions")
        self.assertEqual((metric["before"], metric["after"]), (1, 0))
        fixed = self.workspace / "output/fixed.odt"
        before = automatic_style_list(source)
        second = [index for index, (name, _) in enumerate(before) if name == doubled][1]
        self.assertEqual(
            automatic_style_list(fixed),
            before[:second] + before[second + 1:],
            "exactly the second copy is removed; the first keeps its place",
        )
        self.assertEqual(body_bytes(fixed), body_bytes(source))

        (self.workspace / "step2.odt").write_bytes(fixed.read_bytes())
        plan, _ = self.plan_commit(
            sha256(fixed.read_bytes()),
            style_family=family,
            operation=CONVERGE,
            source="step2.odt",
            output="output/converged.odt",
        )
        metric = plan.response["result"]["operations"][0]["metric"]
        self.assertEqual((metric["before"], metric["after"]), (1, 0))
        return content_tree(self.workspace / "output/converged.odt")

    def test_table_column_duplicate_is_removed_and_unblocks_convergence(self) -> None:
        converged = self.deduplicate_then_converge(
            "table-column", COLUMN_VIEW, COLUMN_BODY, "COLD-A"
        )
        self.assertEqual(
            [
                (element.get(TABLE_STYLE_NAME), element.get(TABLE_COLUMNS_REPEATED))
                for element in converged.iter(f"{{{TABLE}}}table-column")
            ],
            [("COLD-A", "3"), ("COLD-A", None)],
        )

    def test_table_duplicate_is_removed_and_unblocks_convergence(self) -> None:
        converged = self.deduplicate_then_converge("table", TABLE_VIEW, TABLE_BODY, "TABD-A")
        self.assertEqual(
            [
                (element.get(f"{{{TABLE}}}name"), element.get(TABLE_STYLE_NAME))
                for element in converged.iter(f"{{{TABLE}}}table")
            ],
            [("TABD-A", "TABD-A"), ("TABD-B", "TABD-A")],
        )

    def test_table_column_divergent_copies_and_a_styles_part_copy_refuse(self) -> None:
        divergent = column("COLD-A", "1in") + column("COLD-B", "1in") + column("COLD-A", "2in")
        self.assert_refused(
            self.stage(content_xml(divergent, body=COLUMN_BODY)),
            DIVERGENT_MESSAGE,
            style_family="table-column",
        )
        self.assert_refused(
            self.stage(
                content_xml(COLUMN_VIEW, body=COLUMN_BODY),
                styles_xml(column("COLD-A", "1in")),
            ),
            OUTSIDE_VIEW_MESSAGE,
            style_family="table-column",
        )

    def test_table_divergent_copies_and_a_styles_part_copy_refuse(self) -> None:
        divergent = (
            table_style("TABD-A", "4in") + table_style("TABD-B", "4in") + table_style("TABD-A", "5in")
        )
        self.assert_refused(
            self.stage(content_xml(divergent, body=TABLE_BODY)),
            DIVERGENT_MESSAGE,
            style_family="table",
        )
        self.assert_refused(
            self.stage(
                content_xml(TABLE_VIEW, body=TABLE_BODY),
                styles_xml(table_style("TABD-A", "4in")),
            ),
            OUTSIDE_VIEW_MESSAGE,
            style_family="table",
        )

    def test_divergent_copies_refuse_the_document(self) -> None:
        view = cell("A", "0.1cm") + cell("B", "0.2cm") + cell("A", "0.9cm")
        self.assert_refused(self.stage(content_xml(view)), DIVERGENT_MESSAGE)

    def test_same_name_outside_the_view_refuses_the_document(self) -> None:
        self.assert_refused(
            self.stage(content_xml(VIEW, second=cell("A", "0.1cm"))),
            OUTSIDE_VIEW_MESSAGE,
        )

    def test_outside_view_scan_does_not_filter_family(self) -> None:
        foreign = '<style:style style:name="A" style:family="paragraph"/>'
        self.assert_refused(
            self.stage(content_xml(VIEW, second=foreign)),
            OUTSIDE_VIEW_MESSAGE,
        )

    def test_same_name_in_styles_part_refuses_the_document(self) -> None:
        self.assert_refused(
            self.stage(content_xml(VIEW), styles_xml(cell("A", "0.1cm"))),
            OUTSIDE_VIEW_MESSAGE,
        )

    def test_styles_part_scan_does_not_filter_family(self) -> None:
        foreign = '<style:style style:name="A" style:family="paragraph"/>'
        self.assert_refused(
            self.stage(content_xml(VIEW), styles_xml(foreign)),
            OUTSIDE_VIEW_MESSAGE,
        )

    def test_a_name_reused_across_families_refuses_the_document(self) -> None:
        # `B` is not duplicated: the clause reads every name in the container.
        for colliding in ("A", "B"):
            with self.subTest(colliding=colliding):
                foreign = f'<style:style style:name="{colliding}" style:family="paragraph"/>'
                self.assert_refused(
                    self.stage(content_xml(VIEW + foreign)),
                    FAMILY_COLLISION_MESSAGE,
                )

    def test_an_automatic_style_without_a_name_refuses_the_document(self) -> None:
        self.assert_refused(
            self.stage(content_xml(VIEW + '<style:style style:family="table-cell"/>')),
            NAMELESS_MESSAGE,
        )

    def test_other_names_in_a_second_container_are_untouched(self) -> None:
        second = cell("X", "0.5cm") + cell("X", "0.5cm")
        digest = self.stage(content_xml(VIEW, second=second))
        self.plan_commit(digest)
        self.assertEqual(self.repaired_content().count('style:name="X"'), 2)

    def test_no_duplicates_returns_the_convergence_signal(self) -> None:
        digest = self.stage(content_xml(cell("A", "0.1cm") + cell("B", "0.2cm")))
        result = self.invoke(self.request(digest, "plan"))
        self.assertEqual(result.response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED")

    def test_every_undeclared_part_is_byte_identical(self) -> None:
        digest = self.stage(content_xml(VIEW))
        with zipfile.ZipFile(self.workspace / "doc.odt") as archive:
            before = {
                name: archive.read(name)
                for name in ("mimetype", "styles.xml", "settings.xml", "meta.xml",
                             "META-INF/manifest.xml")
            }
        self.plan_commit(digest)
        with zipfile.ZipFile(self.workspace / "output/fixed.odt") as archive:
            after = {name: archive.read(name) for name in before}
        self.assertEqual(after, before)


if __name__ == "__main__":
    unittest.main()
