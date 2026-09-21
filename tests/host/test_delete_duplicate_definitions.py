# SPDX-License-Identifier: MIT OR Apache-2.0
"""Protocol coverage for delete_duplicate_automatic_style_definitions v1."""

import hashlib
import io
import json
import pathlib
import tempfile
import unittest
import zipfile

from odf_rs_host import RustToolHost, ToolConfig


ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = ROOT / "target/debug/odf-tool"
REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())
OPERATION = "delete_duplicate_automatic_style_definitions"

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
VIEW = cell("A", "0.1cm") + cell("B", "0.2cm") + cell("A", "0.1cm")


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
    ) -> dict:
        request = {
            "protocolVersion": 1,
            "requestId": f"dedup-{mode}",
            "action": "repair",
            "source": "doc.odt",
            "expectedSourceSha256": digest,
            "output": output,
            "operations": [{
                "name": OPERATION,
                "operationVersion": VERSION,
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

    def plan_commit(self, digest: str, *, style_family: str = "table-cell"):
        plan = self.invoke(self.request(digest, "plan", style_family=style_family))
        self.assertEqual(plan.exit_code, 0, plan.response)
        commit = self.invoke(self.request(
            digest,
            "commit",
            style_family=style_family,
            plan_sha256=plan.response["result"]["planSha256"],
        ))
        self.assertEqual(commit.exit_code, 0, commit.response)
        return plan, commit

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
        self.assertEqual(entry["styleFamily"], ["table-cell", "table-row"])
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
        for family in ("paragraph", "text", "table", "graphic"):
            with self.subTest(family=family), self.assertRaises(Exception):
                self.host.invoke(self.request(digest, "plan", style_family=family))

    def assert_refused(self, digest: str, message: str) -> None:
        result = self.invoke(self.request(digest, "plan"))
        self.assertEqual(result.exit_code, 5, result.response)
        self.assertEqual(
            result.response["error"]["code"],
            "REPAIR_PRECONDITION_UNSUPPORTED",
        )
        self.assertEqual(result.response["error"]["message"], message)
        self.assertFalse((self.workspace / "output/fixed.odt").exists())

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
