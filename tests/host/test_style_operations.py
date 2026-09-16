# SPDX-License-Identifier: MIT OR Apache-2.0
"""Host tests for the style operations: a five-case regression gate.

Each case walks the full protocol flow: plan (deterministic) -> a commit
with a tampered planSha256 (which must be rejected) -> the correct commit ->
entry-level preservation -> targeted semantic-effect assertions ->
strict-odf validation.
"""
import hashlib
import io
import os
import pathlib
import shutil
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

from odf_rs_host import ProtocolError, RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(
    os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool")
)
CORPUS = ROOT / "fixtures/styles/corpus"

NS_STYLE = "urn:oasis:names:tc:opendocument:xmlns:style:1.0"
NS_TEXT = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
NS_FO = "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"
NS_OFFICE = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def part_root(path: pathlib.Path, part: str) -> ET.Element:
    with zipfile.ZipFile(path) as archive:
        return ET.parse(io.BytesIO(archive.read(part))).getroot()


def find_style(root: ET.Element, name: str) -> ET.Element | None:
    for element in root.iter(f"{{{NS_STYLE}}}style"):
        if element.get(f"{{{NS_STYLE}}}name") == name:
            return element
    return None


def style_attr(style: ET.Element, props_local: str, attr: str) -> str | None:
    for child in style:
        if child.tag == f"{{{NS_STYLE}}}{props_local}":
            value = child.get(f"{{{NS_FO}}}{attr}")
            if value is not None:
                return value
    return None


def paragraph_style_names(path: pathlib.Path) -> list[str]:
    root = part_root(path, "content.xml")
    names = []
    for element in root.iter():
        if element.tag in (f"{{{NS_TEXT}}}p", f"{{{NS_TEXT}}}h"):
            names.append(element.get(f"{{{NS_TEXT}}}style-name"))
    return names


class StyleOperationProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-style-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage_fixture(self, fixture: str) -> str:
        shutil.copyfile(CORPUS / fixture, self.workspace / fixture)
        return sha256(self.workspace / fixture)

    def apply_request(
        self,
        fixture: str,
        source_sha256: str,
        operation: dict,
        mode: str,
        plan_sha256: str | None = None,
    ) -> dict:
        request = {
            "protocolVersion": 1,
            "requestId": f"style-{mode}",
            "action": "apply",
            "source": fixture,
            "expectedSourceSha256": source_sha256,
            "output": "output/result.odt",
            "operations": [operation],
            "options": {
                "validationProfile": "strict-odf",
                "odfVersion": "1.4",
                "mode": mode,
            },
        }
        if plan_sha256 is not None:
            request["expectedPlanSha256"] = plan_sha256
        return request

    def run_case(self, fixture: str, operation: dict, changed_parts: set[str]):
        """Shared flow; returns (source path, output path, commit response)."""
        source_sha256 = self.stage_fixture(fixture)

        plan_a = self.host.invoke(
            self.apply_request(fixture, source_sha256, operation, "plan")
        )
        self.assertEqual(plan_a.exit_code, 0, plan_a.response)
        plan_b = self.host.invoke(
            self.apply_request(fixture, source_sha256, operation, "plan")
        )
        plan_sha256 = plan_a.response["result"]["planSha256"]
        # plan is deterministic
        self.assertEqual(plan_sha256, plan_b.response["result"]["planSha256"])
        status = plan_a.response["result"]["operations"][0]
        self.assertEqual(status["status"], "planned")
        self.assertIn(status["changedPart"], changed_parts)

        # A tampered planSha256 must be rejected and produce no output
        tampered = self.host.invoke(
            self.apply_request(fixture, source_sha256, operation, "commit", "0" * 64)
        )
        self.assertNotEqual(tampered.exit_code, 0)
        self.assertEqual(tampered.response["error"]["code"], "PLAN_HASH_MISMATCH")
        self.assertFalse((self.workspace / "output/result.odt").exists())

        commit = self.host.invoke(
            self.apply_request(fixture, source_sha256, operation, "commit", plan_sha256)
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertTrue(commit.response["result"]["output"]["validation"]["valid"])
        self.assertEqual(
            commit.response["result"]["operations"][0]["status"], "applied"
        )

        source = self.workspace / fixture
        output = self.workspace / "output/result.odt"
        self.assertTrue(output.exists())

        # Entry-level preservation -- only the declared part is allowed to differ
        with zipfile.ZipFile(source) as a, zipfile.ZipFile(output) as b:
            self.assertEqual(
                [i.filename for i in a.infolist()],
                [i.filename for i in b.infolist()],
            )
            self.assertEqual(b.infolist()[0].filename, "mimetype")
            self.assertEqual(b.infolist()[0].compress_type, zipfile.ZIP_STORED)
            for x, y in zip(a.infolist(), b.infolist()):
                if x.filename.endswith("/"):
                    continue
                same = a.read(x) == b.read(y)
                if x.filename in changed_parts:
                    self.assertFalse(same, f"{x.filename} was declared rewritten but did not change")
                else:
                    self.assertTrue(same, f"{x.filename} was not declared but was changed")
        return source, output

    def test_c1_in_place_set_on_unshared_automatic_style(self) -> None:
        operation = {
            "name": "set_style_properties",
            "operationVersion": 8,
            "target": {
                "documentFamily": "text",
                "anchorType": "paragraph-path",
                "anchor": "1",
            },
            "arguments": {
                "styleProperties": [
                    {"propertyKey": "style:paragraph-properties/fo:text-align", "propertyValue": "left"}
                ],
            },
            "preconditions": {"expectedStyleName": "P1"},
        }
        source, output = self.run_case(
            "STYLES-ODT-AUTOMATIC.odt", operation, {"content.xml"}
        )
        content = part_root(output, "content.xml")
        style = find_style(content, "P1")
        self.assertEqual(style_attr(style, "paragraph-properties", "text-align"), "left")
        # In-place change: must not produce a CoW style, anchor unchanged
        self.assertIsNone(find_style(content, "P7OP1"))
        self.assertEqual(paragraph_style_names(source), paragraph_style_names(output))

    def test_c2_copy_on_write_on_shared_common_style(self) -> None:
        operation = {
            "name": "set_style_properties",
            "operationVersion": 8,
            "target": {
                "documentFamily": "text",
                "anchorType": "paragraph-path",
                "anchor": "1",
            },
            "arguments": {
                "styleProperties": [
                    {"propertyKey": "style:text-properties/fo:font-weight", "propertyValue": "bold"}
                ],
            },
            "preconditions": {"expectedStyleName": "Standard"},
        }
        source, output = self.run_case(
            "STYLES-ODT-STYLE-CHAIN.odt", operation, {"content.xml"}
        )
        content = part_root(output, "content.xml")
        cow = find_style(content, "P7OP1")
        self.assertIsNotNone(cow)
        self.assertEqual(cow.get(f"{{{NS_STYLE}}}parent-style-name"), "Standard")
        self.assertEqual(style_attr(cow, "text-properties", "font-weight"), "bold")
        before = paragraph_style_names(source)
        after = paragraph_style_names(output)
        # Only address 1 is reanchored; other nodes (including another Standard user) are untouched
        self.assertEqual(after[1], "P7OP1")
        self.assertEqual(before[:1] + before[2:], after[:1] + after[2:])

    def test_c3_create_style_in_styles_part(self) -> None:
        operation = {
            "name": "create_paragraph_style",
            "operationVersion": 3,
            "target": {
                "documentFamily": "text",
                "anchorType": "style-catalog",
                "anchor": "Callout",
            },
            "arguments": {
                "parentStyleName": "Text_20_Body",
                "styleProperties": [
                    {
                        "propertyKey": "style:paragraph-properties/fo:margin-left",
                        "propertyValue": "0.8cm",
                    },
                    {
                        "propertyKey": "style:text-properties/fo:color",
                        "propertyValue": "#0070c0",
                    },
                ],
            },
            "preconditions": {"expectedAbsent": True},
        }
        source, output = self.run_case(
            "STYLES-ODT-STYLE-CHAIN.odt", operation, {"styles.xml"}
        )
        styles = part_root(output, "styles.xml")
        created = find_style(styles, "Callout")
        self.assertIsNotNone(created)
        self.assertEqual(created.get(f"{{{NS_STYLE}}}parent-style-name"), "Text_20_Body")
        self.assertEqual(style_attr(created, "paragraph-properties", "margin-left"), "0.8cm")
        self.assertEqual(style_attr(created, "text-properties", "color"), "#0070c0")
        self.assertEqual(paragraph_style_names(source), paragraph_style_names(output))

    def test_c4_reanchor_deduplicates_identical_styles(self) -> None:
        operation = {
            "name": "reanchor_paragraph_style",
            "operationVersion": 3,
            "target": {
                "documentFamily": "text",
                "anchorType": "paragraph-path",
                "anchor": "2",
            },
            "arguments": {"styleName": "P1"},
            "preconditions": {"expectedStyleName": "P2"},
        }
        _, output = self.run_case(
            "STYLES-ODT-CONVERTED-LIKE.odt", operation, {"content.xml"}
        )
        content = part_root(output, "content.xml")
        self.assertEqual(paragraph_style_names(output)[2], "P1")
        # Deduplication only changes the reference; P2's definition is kept (style deletion is out of scope for v1)
        self.assertIsNotNone(find_style(content, "P2"))

    def test_c5_style_mode_updates_all_users(self) -> None:
        operation = {
            "name": "set_style_properties",
            "operationVersion": 8,
            "target": {
                "documentFamily": "text",
                "anchorType": "style-name",
                "anchor": "Quotation",
            },
            "arguments": {
                "styleProperties": [
                    {"propertyKey": "style:paragraph-properties/fo:margin-left", "propertyValue": "1.5cm"}
                ],
            },
            "preconditions": {"expectedStyleName": "Quotation"},
        }
        _, output = self.run_case(
            "STYLES-ODT-AUTOMATIC.odt", operation, {"styles.xml"}
        )
        styles = part_root(output, "styles.xml")
        quotation = find_style(styles, "Quotation")
        self.assertEqual(
            style_attr(quotation, "paragraph-properties", "margin-left"), "1.5cm"
        )

    def test_precondition_mismatch_is_fail_closed(self) -> None:
        fixture = "STYLES-ODT-AUTOMATIC.odt"
        source_sha256 = self.stage_fixture(fixture)
        operation = {
            "name": "set_style_properties",
            "operationVersion": 8,
            "target": {
                "documentFamily": "text",
                "anchorType": "paragraph-path",
                "anchor": "1",
            },
            "arguments": {
                "styleProperties": [
                    {"propertyKey": "style:paragraph-properties/fo:text-align", "propertyValue": "left"}
                ],
            },
            "preconditions": {"expectedStyleName": "NotThisStyle"},
        }
        plan = self.host.invoke(
            self.apply_request(fixture, source_sha256, operation, "plan")
        )
        self.assertNotEqual(plan.exit_code, 0)
        self.assertEqual(
            plan.response["error"]["code"], "OPERATION_STYLE_PRECONDITION_MISMATCH"
        )

    def test_a_cell_address_is_accepted_by_set_style_properties(self) -> None:
        # This explanation is deliberately a comment, not a docstring, so
        # that a verbose-output presence check still sees ` ... ok` on the
        # test name's own line.
        #
        # Walks the full protocol boundary: plan (deterministic) -> commit
        # -> entry-level preservation -> semantic effect. The fixture is
        # **synthetic**, and is a rewrite of
        # `fixtures/corpus/CORPUS-ODT-MIN.odt` rather than hand-written
        # content.xml: a hand-written one would be blocked by
        # `SOURCE_DOCUMENT_INVALID` before it ever reached the boundary
        # under test.
        #
        # `operationVersion` is **4**: a v3 -> v4 bump.
        table_ns = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"
        automatic = (
            '<style:style style:name="CO1" style:family="table-column">'
            '<style:table-column-properties style:column-width="2in"/></style:style>'
            '<style:style style:name="RO1" style:family="table-row">'
            '<style:table-row-properties style:row-height="0.5in"/></style:style>'
            '<style:style style:name="CE1" style:family="table-cell">'
            '<style:table-cell-properties fo:background-color="#eeeeee"/></style:style>'
            '<style:style style:name="CE2" style:family="table-cell">'
            '<style:table-cell-properties fo:background-color="#dddddd"/></style:style>'
        )

        def table_cell(style_name: str | None, text: str) -> str:
            anchor = f' table:style-name="{style_name}"' if style_name else ""
            return f"<table:table-cell{anchor}><text:p>{text}</text:p></table:table-cell>"

        # `office:text`'s element children: 0 is `text:sequence-decls`, 1
        # is the body paragraph, 2 is the table; under the table, 0/1 are
        # columns and 2/3 are rows. So the shared cell is at `2/2/0`, and
        # the single-user cell is at `2/3/0`.
        body = (
            '<text:p text:style-name="Standard">lead</text:p>'
            '<table:table table:name="T1">'
            '<table:table-column table:style-name="CO1"/>'
            '<table:table-column table:style-name="CO1"/>'
            '<table:table-row table:style-name="RO1">'
            + table_cell("CE1", "a")
            + table_cell("CE1", "b")
            + "</table:table-row>"
            '<table:table-row table:style-name="RO1">'
            + table_cell("CE2", "c")
            + table_cell(None, "d")
            + "</table:table-row></table:table>"
        )

        base = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
        with zipfile.ZipFile(base) as archive:
            original = archive.read("content.xml").decode("utf-8")
        self.assertIn("<office:automatic-styles/>", original)
        rewritten = original.replace(
            "<office:automatic-styles/>",
            f"<office:automatic-styles>{automatic}</office:automatic-styles>",
            1,
        )
        head = rewritten.index("</text:sequence-decls>") + len("</text:sequence-decls>")
        tail = rewritten.index("</office:text>", head)
        rewritten = rewritten[:head] + body + rewritten[tail:]

        fixture = "SYN-CELL-HOST.odt"
        target = self.workspace / fixture
        with zipfile.ZipFile(base) as source, zipfile.ZipFile(target, "w") as out:
            for info in source.infolist():
                payload = (
                    rewritten.encode("utf-8")
                    if info.filename == "content.xml"
                    else source.read(info.filename)
                )
                written = zipfile.ZipInfo(info.filename, (1980, 1, 1, 0, 0, 0))
                written.compress_type = info.compress_type
                written.create_system = info.create_system
                written.external_attr = info.external_attr
                out.writestr(written, payload)
        source_sha256 = sha256(target)

        def operation(anchor: str, expected: str) -> dict:
            return {
                "name": "set_style_properties",
                "operationVersion": 8,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "paragraph-path",
                    "anchor": anchor,
                },
                "arguments": {
                    "styleProperties": [
                        {"propertyKey": "style:table-cell-properties/fo:background-color", "propertyValue": "#ffff00"}
                    ],
                },
                "preconditions": {"expectedStyleName": expected},
            }

        def plan_status(anchor: str, expected: str) -> tuple[str, dict]:
            response = self.host.invoke(
                self.apply_request(fixture, source_sha256, operation(anchor, expected), "plan")
            )
            self.assertEqual(response.exit_code, 0, response.response)
            status = response.response["result"]["operations"][0]
            self.assertEqual(status["status"], "planned")
            self.assertEqual(status["matchedTarget"], f"paragraph-path:{anchor}")
            self.assertEqual(status["changedPart"], "content.xml")
            return response.response["result"]["planSha256"], status

        # A single-user cell: the address is accepted, and the arm is
        # in-place. `mode` is not a response field, so its protocol-boundary
        # witness is the audit hash.
        _, in_place = plan_status("2/3/0", "CE2")
        self.assertEqual(
            in_place["replacementValueSha256"],
            hashlib.sha256(b"in-place").hexdigest(),
        )

        # A shared cell: must go through clone.
        plan_sha256, shared = plan_status("2/2/0", "CE1")
        self.assertEqual(
            shared["replacementValueSha256"],
            hashlib.sha256(b"copy-on-write:P7OP1").hexdigest(),
        )

        commit = self.host.invoke(
            self.apply_request(
                fixture, source_sha256, operation("2/2/0", "CE1"), "commit", plan_sha256
            )
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertTrue(commit.response["result"]["output"]["validation"]["valid"])
        self.assertEqual(commit.response["result"]["operations"][0]["status"], "applied")

        output = self.workspace / "output/result.odt"
        self.assertTrue(output.exists())
        # Entry-level preservation: only the declared content.xml may differ.
        with zipfile.ZipFile(target) as a, zipfile.ZipFile(output) as b:
            self.assertEqual(
                [i.filename for i in a.infolist()], [i.filename for i in b.infolist()]
            )
            for entry in a.infolist():
                if entry.filename.endswith("/"):
                    continue
                same = a.read(entry.filename) == b.read(entry.filename)
                self.assertEqual(same, entry.filename != "content.xml", entry.filename)

        content = part_root(output, "content.xml")
        cow = find_style(content, "P7OP1")
        self.assertIsNotNone(cow)
        self.assertEqual(cow.get(f"{{{NS_STYLE}}}family"), "table-cell")
        # Clone rather than a parent link.
        self.assertIsNone(cow.get(f"{{{NS_STYLE}}}parent-style-name"))
        self.assertEqual(
            style_attr(cow, "table-cell-properties", "background-color"), "#ffff00"
        )
        # The original definition is unchanged, and only the target cell is reanchored.
        self.assertEqual(
            style_attr(find_style(content, "CE1"), "table-cell-properties", "background-color"),
            "#eeeeee",
        )
        self.assertEqual(
            [
                element.get(f"{{{table_ns}}}style-name")
                for element in content.iter(f"{{{table_ns}}}table-cell")
            ],
            ["P7OP1", "CE1", "CE2", None],
        )

    def test_a_shared_automatic_paragraph_style_is_cloned(self) -> None:
        # Copy-on-write of a shared content automatic paragraph style must
        # clone it rather than create a style whose parent is the automatic
        # style: LibreOffice does not resolve such a parent, so the inherited
        # properties would be lost. The fixture is a synthetic rewrite of
        # `fixtures/corpus/CORPUS-ODT-MIN.odt`, as in the cell test above.
        automatic = (
            '<style:style style:name="P1" style:family="paragraph"'
            ' style:parent-style-name="Standard">'
            '<style:paragraph-properties fo:line-height="0.847cm"/></style:style>'
        )
        # `office:text`'s element children: 0 is `text:sequence-decls`, and
        # 1/2 are the two paragraphs sharing P1.
        body = (
            '<text:p text:style-name="P1">a</text:p>'
            '<text:p text:style-name="P1">b</text:p>'
        )

        base = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
        with zipfile.ZipFile(base) as archive:
            original = archive.read("content.xml").decode("utf-8")
        self.assertIn("<office:automatic-styles/>", original)
        rewritten = original.replace(
            "<office:automatic-styles/>",
            f"<office:automatic-styles>{automatic}</office:automatic-styles>",
            1,
        )
        head = rewritten.index("</text:sequence-decls>") + len("</text:sequence-decls>")
        tail = rewritten.index("</office:text>", head)
        rewritten = rewritten[:head] + body + rewritten[tail:]

        fixture = "SYN-PARAGRAPH-HOST.odt"
        target = self.workspace / fixture
        with zipfile.ZipFile(base) as source, zipfile.ZipFile(target, "w") as out:
            for info in source.infolist():
                payload = (
                    rewritten.encode("utf-8")
                    if info.filename == "content.xml"
                    else source.read(info.filename)
                )
                written = zipfile.ZipInfo(info.filename, (1980, 1, 1, 0, 0, 0))
                written.compress_type = info.compress_type
                written.create_system = info.create_system
                written.external_attr = info.external_attr
                out.writestr(written, payload)
        source_sha256 = sha256(target)

        operation = {
            "name": "set_style_properties",
            "operationVersion": 8,
            "target": {
                "documentFamily": "text",
                "anchorType": "paragraph-path",
                "anchor": "2",
            },
            "arguments": {
                "styleProperties": [
                    {"propertyKey": "style:text-properties/fo:letter-spacing", "propertyValue": "-0.03cm"}
                ],
            },
            "preconditions": {"expectedStyleName": "P1"},
        }
        plan = self.host.invoke(
            self.apply_request(fixture, source_sha256, operation, "plan")
        )
        self.assertEqual(plan.exit_code, 0, plan.response)
        status = plan.response["result"]["operations"][0]
        self.assertEqual(
            status["replacementValueSha256"],
            hashlib.sha256(b"copy-on-write:P7OP1").hexdigest(),
        )
        commit = self.host.invoke(
            self.apply_request(
                fixture,
                source_sha256,
                operation,
                "commit",
                plan.response["result"]["planSha256"],
            )
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertTrue(commit.response["result"]["output"]["validation"]["valid"])

        content = part_root(self.workspace / "output/result.odt", "content.xml")
        cow = find_style(content, "P7OP1")
        self.assertIsNotNone(cow)
        self.assertEqual(cow.get(f"{{{NS_STYLE}}}family"), "paragraph")
        # The clone keeps the original's own parent and properties.
        self.assertEqual(cow.get(f"{{{NS_STYLE}}}parent-style-name"), "Standard")
        self.assertEqual(style_attr(cow, "paragraph-properties", "line-height"), "0.847cm")
        self.assertEqual(style_attr(cow, "text-properties", "letter-spacing"), "-0.03cm")
        self.assertIsNone(style_attr(find_style(content, "P1"), "text-properties", "letter-spacing"))
        self.assertEqual(
            paragraph_style_names(self.workspace / "output/result.odt"), ["P1", "P7OP1"]
        )

    def test_several_properties_land_together_and_replace_a_loext_indent(self) -> None:
        # One change sets a paragraph's letter spacing and left margin. The
        # style also carries LibreOffice's `loext:margin-left` in `ic` after
        # the `fo:` attribute; LibreOffice lays the paragraph out with the
        # later of the two, so the assignment must remove it. The projection
        # afterwards reports the margin from the `fo:` value. The fixture is a
        # synthetic rewrite of `fixtures/corpus/CORPUS-ODT-MIN.odt`.
        loext = "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0"
        automatic = (
            '<style:style style:name="P1" style:family="paragraph">'
            '<style:paragraph-properties fo:margin-left="0cm" loext:margin-left="2.08ic"'
            ' loext:text-indent="-2.08ic"/>'
            '<style:text-properties style:font-size-asian="12pt"/></style:style>'
        )
        base = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
        with zipfile.ZipFile(base) as archive:
            original = archive.read("content.xml").decode("utf-8")
        rewritten = original.replace(
            "<office:document-content ", f'<office:document-content xmlns:loext="{loext}" ', 1
        ).replace(
            "<office:automatic-styles/>",
            f"<office:automatic-styles>{automatic}</office:automatic-styles>",
            1,
        )
        head = rewritten.index("</text:sequence-decls>") + len("</text:sequence-decls>")
        tail = rewritten.index("</office:text>", head)
        rewritten = rewritten[:head] + '<text:p text:style-name="P1">a</text:p>' + rewritten[tail:]

        fixture = "SYN-LOEXT-SET-HOST.odt"
        target = self.workspace / fixture
        with zipfile.ZipFile(base) as source, zipfile.ZipFile(target, "w") as out:
            for info in source.infolist():
                payload = (
                    rewritten.encode("utf-8")
                    if info.filename == "content.xml"
                    else source.read(info.filename)
                )
                written = zipfile.ZipInfo(info.filename, (1980, 1, 1, 0, 0, 0))
                written.compress_type = info.compress_type
                written.create_system = info.create_system
                written.external_attr = info.external_attr
                out.writestr(written, payload)
        source_sha256 = sha256(target)

        operation = {
            "name": "set_style_properties",
            "operationVersion": 8,
            "target": {"documentFamily": "text", "anchorType": "paragraph-path", "anchor": "1"},
            "arguments": {
                "styleProperties": [
                    {"propertyKey": "style:text-properties/fo:letter-spacing", "propertyValue": "-0.01cm"},
                    {"propertyKey": "style:paragraph-properties/fo:margin-left", "propertyValue": "-1cm"},
                ]
            },
            "preconditions": {"expectedStyleName": "P1"},
        }
        request = {
            "protocolVersion": 1,
            "requestId": "style-loext-plan",
            "action": "apply",
            "source": fixture,
            "expectedSourceSha256": source_sha256,
            "output": "output/result.odt",
            "operations": [operation],
            "options": {"validationProfile": "extended-odf", "mode": "plan"},
        }
        plan = self.host.invoke(request)
        self.assertEqual(plan.exit_code, 0, plan.response)
        request.update(
            requestId="style-loext-commit",
            options={"validationProfile": "extended-odf", "mode": "commit"},
            expectedPlanSha256=plan.response["result"]["planSha256"],
        )
        commit = self.host.invoke(request)
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertTrue(commit.response["result"]["output"]["validation"]["valid"])

        output = self.workspace / "output/result.odt"
        style = find_style(part_root(output, "content.xml"), "P1")
        self.assertIsNone(find_style(part_root(output, "content.xml"), "P7OP1"))
        paragraph = style.find(f"{{{NS_STYLE}}}paragraph-properties")
        self.assertEqual(
            dict(paragraph.attrib),
            {f"{{{NS_FO}}}margin-left": "-1cm", f"{{{loext}}}text-indent": "-2.08ic"},
        )
        self.assertEqual(style_attr(style, "text-properties", "letter-spacing"), "-0.01cm")

        projected = self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "style-loext-project",
                "action": "project",
                "source": "output/result.odt",
                "expectedSourceSha256": sha256(output),
                "options": {"addresses": ["1"]},
            }
        )
        self.assertEqual(projected.exit_code, 0, projected.response)
        (node,) = projected.response["result"]["nodes"]
        indents = node["effectiveIndents"]
        self.assertEqual(indents["marginLeft"]["pt"], -28.35)
        self.assertEqual(
            indents["marginLeft"]["source"]["attribute"], "style:paragraph-properties/fo:margin-left"
        )
        self.assertEqual(indents["textIndent"]["pt"], -24.96)

    def test_style_operations_in_one_request_run_in_order(self) -> None:
        fixture = "STYLES-ODT-STYLE-CHAIN.odt"
        source_sha256 = self.stage_fixture(fixture)
        create = {
            "name": "create_paragraph_style",
            "operationVersion": 3,
            "target": {"documentFamily": "text", "anchorType": "style-catalog", "anchor": "Callout"},
            "arguments": {
                "parentStyleName": "Text_20_Body",
                "styleProperties": [
                    {"propertyKey": "style:text-properties/fo:color", "propertyValue": "#0070c0"}
                ],
            },
            "preconditions": {"expectedAbsent": True},
        }
        # Reanchoring to `Callout` and editing it only work after it is created.
        reanchor = {
            "name": "reanchor_paragraph_style",
            "operationVersion": 3,
            "target": {"documentFamily": "text", "anchorType": "paragraph-path", "anchor": "1"},
            "arguments": {"styleName": "Callout"},
            "preconditions": {"expectedStyleName": "Standard"},
        }
        edit = {
            "name": "set_style_properties",
            "operationVersion": 8,
            "target": {"documentFamily": "text", "anchorType": "style-name", "anchor": "Callout"},
            "arguments": {
                "styleProperties": [
                    {"propertyKey": "style:paragraph-properties/fo:margin-left", "propertyValue": "0.8cm"}
                ]
            },
            "preconditions": {"expectedStyleName": "Callout"},
        }

        def request(operations: list[dict], mode: str, plan_sha256: str | None = None) -> dict:
            value = self.apply_request(fixture, source_sha256, {}, mode, plan_sha256)
            value["operations"] = operations
            return value

        plan = self.host.invoke(request([create, reanchor, edit], "plan"))
        self.assertEqual(plan.exit_code, 0, plan.response)
        statuses = plan.response["result"]["operations"]
        self.assertEqual([status["index"] for status in statuses], [0, 1, 2])
        self.assertEqual(
            [status["changedPart"] for status in statuses],
            ["styles.xml", "content.xml", "styles.xml"],
        )
        commit = self.host.invoke(
            request([create, reanchor, edit], "commit", plan.response["result"]["planSha256"])
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertTrue(commit.response["result"]["output"]["validation"]["valid"])
        self.assertEqual(
            [status["status"] for status in commit.response["result"]["operations"]],
            ["applied"] * 3,
        )

        source = self.workspace / fixture
        output = self.workspace / "output/result.odt"
        before = paragraph_style_names(source)
        after = paragraph_style_names(output)
        self.assertEqual(after[1], "Callout")
        self.assertEqual(before[:1] + before[2:], after[:1] + after[2:])
        callout = find_style(part_root(output, "styles.xml"), "Callout")
        self.assertEqual(style_attr(callout, "text-properties", "color"), "#0070c0")
        self.assertEqual(style_attr(callout, "paragraph-properties", "margin-left"), "0.8cm")
        output.unlink()

        # The first copy-on-write moves paragraph 1 off `Standard`, so a second
        # operation still expecting `Standard` there fails, and nothing is written.
        bold = {
            "name": "set_style_properties",
            "operationVersion": 8,
            "target": {"documentFamily": "text", "anchorType": "paragraph-path", "anchor": "1"},
            "arguments": {
                "styleProperties": [
                    {"propertyKey": "style:text-properties/fo:font-weight", "propertyValue": "bold"}
                ]
            },
            "preconditions": {"expectedStyleName": "Standard"},
        }
        stale = self.host.invoke(request([bold, bold], "plan"))
        self.assertNotEqual(stale.exit_code, 0)
        self.assertEqual(stale.response["error"]["code"], "OPERATION_STYLE_PRECONDITION_MISMATCH")

        text = {
            "name": "replace_text_block",
            "operationVersion": 3,
            "target": {"documentFamily": "text", "anchorType": "bookmark", "anchor": "Anchor"},
            "arguments": {"text": "x"},
            "preconditions": {"expectedMatches": 1, "expectedValueSha256": "0" * 64},
        }
        mixed = self.host.invoke(request([bold, text], "plan"))
        self.assertNotEqual(mixed.exit_code, 0)
        self.assertEqual(mixed.response["error"]["code"], "OPERATION_UNSUPPORTED")
        self.assertFalse(output.exists())

    def test_a_duplicate_named_cell_target_returns_operation_target_ambiguous(self) -> None:
        # This explanation is deliberately a comment, not a docstring, so
        # that a verbose-output presence check still sees ` ... ok` on the
        # test name's own line.
        #
        # A protocol-boundary witness for a specific gate: when
        # `content.xml`'s `office:automatic-styles` contains two
        # `style:style` elements of the same family and name,
        # `set_style_properties` returns the public code
        # `OPERATION_TARGET_AMBIGUOUS` (mapped from an existing internal
        # code by an existing arm in `engine.rs`, with zero engine changes),
        # produces no output, and leaves the source untouched.
        #
        # **Does not attach `diagnostics[]`**: both modes check that
        # dimension once, for both plan and commit.
        #
        # The fixture is **synthetic**, and is a rewrite of
        # `fixtures/corpus/CORPUS-ODT-MIN.odt` rather than hand-written
        # content.xml: a hand-written one would be blocked by
        # `SOURCE_DOCUMENT_INVALID` before it ever reached the boundary
        # under test.
        #
        # `operationVersion` is **5**: a v4 -> v5 bump.
        table_ns = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"

        def cell_style(name: str, background: str) -> str:
            return (
                f'<style:style style:name="{name}" style:family="table-cell">'
                f'<style:table-cell-properties fo:background-color="{background}"/>'
                "</style:style>"
            )

        # CE1 has **two** same-family, same-name definitions (different content); CE2 has one.
        automatic = (
            '<style:style style:name="CO1" style:family="table-column">'
            '<style:table-column-properties style:column-width="2in"/></style:style>'
            '<style:style style:name="RO1" style:family="table-row">'
            '<style:table-row-properties style:row-height="0.5in"/></style:style>'
            + cell_style("CE1", "#eeeeee")
            + cell_style("CE1", "#dddddd")
            + cell_style("CE2", "#cccccc")
        )

        def table_cell(style_name: str | None, text: str) -> str:
            anchor = f' table:style-name="{style_name}"' if style_name else ""
            return f"<table:table-cell{anchor}><text:p>{text}</text:p></table:table-cell>"

        # `office:text`'s element children: 0 is `text:sequence-decls`, 1
        # is the body paragraph, 2 is the table; under the table, 0/1 are
        # columns and 2/3 are rows. So the duplicate-named cell is at
        # `2/2/0`, and the uniquely-resolving cell is at `2/3/0`.
        body = (
            '<text:p text:style-name="Standard">lead</text:p>'
            '<table:table table:name="T1">'
            '<table:table-column table:style-name="CO1"/>'
            '<table:table-column table:style-name="CO1"/>'
            '<table:table-row table:style-name="RO1">'
            + table_cell("CE1", "a")
            + table_cell(None, "b")
            + "</table:table-row>"
            '<table:table-row table:style-name="RO1">'
            + table_cell("CE2", "c")
            + table_cell(None, "d")
            + "</table:table-row></table:table>"
        )

        base = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
        with zipfile.ZipFile(base) as archive:
            original = archive.read("content.xml").decode("utf-8")
        self.assertIn("<office:automatic-styles/>", original)
        rewritten = original.replace(
            "<office:automatic-styles/>",
            f"<office:automatic-styles>{automatic}</office:automatic-styles>",
            1,
        )
        head = rewritten.index("</text:sequence-decls>") + len("</text:sequence-decls>")
        tail = rewritten.index("</office:text>", head)
        rewritten = rewritten[:head] + body + rewritten[tail:]

        fixture = "SYN-CELL-DUPLICATE-HOST.odt"
        target = self.workspace / fixture
        with zipfile.ZipFile(base) as source, zipfile.ZipFile(target, "w") as out:
            for info in source.infolist():
                payload = (
                    rewritten.encode("utf-8")
                    if info.filename == "content.xml"
                    else source.read(info.filename)
                )
                written = zipfile.ZipInfo(info.filename, (1980, 1, 1, 0, 0, 0))
                written.compress_type = info.compress_type
                written.create_system = info.create_system
                written.external_attr = info.external_attr
                out.writestr(written, payload)
        source_sha256 = sha256(target)

        # The source genuinely carries two same-named definitions -- otherwise the rejection below could just have a different cause.
        self.assertEqual(
            [
                element.get(f"{{{NS_STYLE}}}name")
                for element in part_root(target, "content.xml").iter(
                    f"{{{NS_STYLE}}}style"
                )
                if element.get(f"{{{NS_STYLE}}}family") == "table-cell"
            ],
            ["CE1", "CE1", "CE2"],
        )

        def operation(anchor: str, expected: str) -> dict:
            return {
                "name": "set_style_properties",
                "operationVersion": 8,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "paragraph-path",
                    "anchor": anchor,
                },
                "arguments": {
                    "styleProperties": [
                        {"propertyKey": "style:table-cell-properties/fo:background-color", "propertyValue": "#ffff00"}
                    ],
                },
                "preconditions": {"expectedStyleName": expected},
            }

        # `plan` runs first: `applyCommitRequest` requires
        # `expectedPlanSha256` (an existing schema constraint, unrelated to
        # this gate), so the commit request must carry a plan hash. This
        # case's plan **is rejected**, so there is no `result.planSha256`
        # in the response to chain from; commit therefore reuses the same
        # shape as `run_case()`'s tamper step (the same `"0" * 64` literal,
        # the same argument position). This makes the assertion stronger,
        # not weaker: the rejection must happen **before** the plan-hash
        # comparison, or this would instead get `PLAN_HASH_MISMATCH`.
        output = self.workspace / "output/result.odt"
        plan = self.host.invoke(
            self.apply_request(fixture, source_sha256, operation("2/2/0", "CE1"), "plan")
        )
        self.assertNotEqual(plan.exit_code, 0, plan.response)
        self.assertNotIn("planSha256", plan.response.get("result") or {})
        for mode, response in (
            ("plan", plan),
            (
                "commit",
                self.host.invoke(
                    self.apply_request(
                        fixture,
                        source_sha256,
                        operation("2/2/0", "CE1"),
                        "commit",
                        "0" * 64,
                    )
                ),
            ),
        ):
            self.assertNotEqual(response.exit_code, 0, response.response)
            self.assertEqual(
                response.response["error"]["code"],
                "OPERATION_TARGET_AMBIGUOUS",
                mode,
            )
            # Does not attach `diagnostics[]`.
            self.assertEqual(response.response.get("diagnostics", []), [], mode)
            self.assertFalse(output.exists(), mode)
        # The source is untouched, byte for byte.
        self.assertEqual(sha256(target), source_sha256)

        # The accepted side: on the same source, the uniquely-resolving
        # cell is still accepted -- what's rejected is that name, not this
        # document and not this operation version.
        planned = self.host.invoke(
            self.apply_request(fixture, source_sha256, operation("2/3/0", "CE2"), "plan")
        )
        self.assertEqual(planned.exit_code, 0, planned.response)
        status = planned.response["result"]["operations"][0]
        self.assertEqual(status["status"], "planned")
        self.assertEqual(status["matchedTarget"], "paragraph-path:2/3/0")
        self.assertEqual(status["changedPart"], "content.xml")

    def test_a_graphic_style_assignment_lands_on_a_frame(self) -> None:
        # This explanation is deliberately a comment, not a docstring, so
        # that a verbose-output presence check still sees ` ... ok` on the
        # test name's own line.
        #
        # Walks the full protocol boundary: plan (deterministic) -> commit
        # (with `expectedPlanSha256`) -> entry-level preservation ->
        # semantic effect. The fixture is **synthetic**, and is a rewrite
        # of `fixtures/corpus/CORPUS-ODT-MIN.odt` rather than hand-written
        # XML: a hand-written one would be blocked by
        # `SOURCE_DOCUMENT_INVALID` before it ever reached the boundary
        # under test.
        #
        # Rebuilding the ZIP preserves each entry's `create_system`: not
        # preserving it would make plan succeed and commit return
        # `OPERATION_POSTCONDITION_FAILED`.
        #
        # `operationVersion` is **6**: a v5 -> v6 bump.
        ns_draw = "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"

        def graphic_style(name: str, parent: str | None, fill: str) -> str:
            link = f' style:parent-style-name="{parent}"' if parent else ""
            return (
                f'<style:style style:name="{name}" style:family="graphic"{link}>'
                f'<style:graphic-properties draw:fill="{fill}"/></style:style>'
            )

        def frame(name: str, style_name: str, text: str) -> str:
            return (
                f'<draw:frame draw:name="{name}" draw:style-name="{style_name}"'
                ' text:anchor-type="as-char" svg:width="2cm" svg:height="1cm">'
                f"<draw:text-box><text:p>{text}</text:p></draw:text-box></draw:frame>"
            )

        # `office:text`'s element children: 0 is `text:sequence-decls`, 1
        # is the body paragraph; three frames hang under that paragraph, so
        # the addresses are `1/0`/`1/1`/`1/2`. GR1 is shared by two frames
        # (⇒ clone), GR2 has a single user (⇒ in-place).
        automatic = graphic_style("GR1", "Graphics", "solid") + graphic_style(
            "GR2", None, "none"
        )
        body = (
            '<text:p text:style-name="Standard">lead'
            + frame("F1", "GR1", "a")
            + frame("F2", "GR1", "b")
            + frame("F3", "GR2", "c")
            + "</text:p>"
        )
        common = (
            '<style:style style:name="Graphics" style:family="graphic">'
            '<style:graphic-properties fo:margin-left="0.2cm"/></style:style>'
        )

        base = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
        with zipfile.ZipFile(base) as archive:
            original = archive.read("content.xml").decode("utf-8")
            original_styles = archive.read("styles.xml").decode("utf-8")
        self.assertIn("<office:automatic-styles/>", original)
        rewritten = original.replace(
            "<office:automatic-styles/>",
            f"<office:automatic-styles>{automatic}</office:automatic-styles>",
            1,
        )
        head = rewritten.index("</text:sequence-decls>") + len("</text:sequence-decls>")
        tail = rewritten.index("</office:text>", head)
        rewritten = rewritten[:head] + body + rewritten[tail:]
        self.assertIn("</office:styles>", original_styles)
        rewritten_styles = original_styles.replace(
            "</office:styles>", f"{common}</office:styles>", 1
        )

        fixture = "SYN-FRAME-HOST.odt"
        target = self.workspace / fixture
        payloads = {"content.xml": rewritten, "styles.xml": rewritten_styles}
        with zipfile.ZipFile(base) as source, zipfile.ZipFile(target, "w") as out:
            for info in source.infolist():
                replacement = payloads.get(info.filename)
                payload = (
                    replacement.encode("utf-8")
                    if replacement is not None
                    else source.read(info.filename)
                )
                written = zipfile.ZipInfo(info.filename, (1980, 1, 1, 0, 0, 0))
                written.compress_type = info.compress_type
                written.create_system = info.create_system
                written.external_attr = info.external_attr
                out.writestr(written, payload)
        source_sha256 = sha256(target)

        def operation(anchor: str, expected: str) -> dict:
            return {
                "name": "set_style_properties",
                "operationVersion": 8,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "paragraph-path",
                    "anchor": anchor,
                },
                "arguments": {
                    # A wrap attribute with the `style:` prefix -- the headline capability rides on this key.
                    "styleProperties": [
                        {"propertyKey": "style:graphic-properties/style:wrap", "propertyValue": "parallel"}
                    ],
                },
                "preconditions": {"expectedStyleName": expected},
            }

        def plan_status(anchor: str, expected: str) -> tuple[str, dict]:
            response = self.host.invoke(
                self.apply_request(
                    fixture, source_sha256, operation(anchor, expected), "plan"
                )
            )
            self.assertEqual(response.exit_code, 0, response.response)
            status = response.response["result"]["operations"][0]
            self.assertEqual(status["status"], "planned")
            self.assertEqual(status["matchedTarget"], f"paragraph-path:{anchor}")
            self.assertEqual(status["changedPart"], "content.xml")
            return response.response["result"]["planSha256"], status

        # A single-user frame: the address is accepted, and the arm is
        # in-place. `mode` is not a response field, so its protocol-boundary
        # witness is the audit hash.
        _, in_place = plan_status("1/2", "GR2")
        self.assertEqual(
            in_place["replacementValueSha256"],
            hashlib.sha256(b"in-place").hexdigest(),
        )

        # A shared frame: must go through clone. Also pins plan determinism.
        plan_sha256, shared = plan_status("1/0", "GR1")
        self.assertEqual(plan_sha256, plan_status("1/0", "GR1")[0])
        self.assertEqual(
            shared["replacementValueSha256"],
            hashlib.sha256(b"copy-on-write:P7OP1").hexdigest(),
        )

        commit = self.host.invoke(
            self.apply_request(
                fixture, source_sha256, operation("1/0", "GR1"), "commit", plan_sha256
            )
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertTrue(commit.response["result"]["output"]["validation"]["valid"])
        self.assertEqual(commit.response["result"]["operations"][0]["status"], "applied")

        output = self.workspace / "output/result.odt"
        self.assertTrue(output.exists())
        # Entry-level preservation: only the declared content.xml may differ.
        with zipfile.ZipFile(target) as a, zipfile.ZipFile(output) as b:
            self.assertEqual(
                [i.filename for i in a.infolist()], [i.filename for i in b.infolist()]
            )
            for entry in a.infolist():
                if entry.filename.endswith("/"):
                    continue
                same = a.read(entry.filename) == b.read(entry.filename)
                self.assertEqual(same, entry.filename != "content.xml", entry.filename)

        content = part_root(output, "content.xml")

        def graphic_attr(style: ET.Element, namespace: str, attr: str) -> str | None:
            for child in style:
                if child.tag == f"{{{NS_STYLE}}}graphic-properties":
                    return child.get(f"{{{namespace}}}{attr}")
            return None

        cow = find_style(content, "P7OP1")
        self.assertIsNotNone(cow)
        self.assertEqual(cow.get(f"{{{NS_STYLE}}}family"), "graphic")
        # Clone keeps the original `style:parent-style-name`, and does
        # **not** add one pointing at the original automatic style.
        self.assertEqual(cow.get(f"{{{NS_STYLE}}}parent-style-name"), "Graphics")
        # Deep copy: the original `draw:fill` is carried over, and the
        # assignment is added on the same properties element.
        self.assertEqual(graphic_attr(cow, ns_draw, "fill"), "solid")
        self.assertEqual(graphic_attr(cow, NS_STYLE, "wrap"), "parallel")
        # The original definition is unchanged in every field.
        original_definition = find_style(content, "GR1")
        self.assertEqual(
            original_definition.get(f"{{{NS_STYLE}}}parent-style-name"), "Graphics"
        )
        self.assertEqual(graphic_attr(original_definition, ns_draw, "fill"), "solid")
        self.assertIsNone(graphic_attr(original_definition, NS_STYLE, "wrap"))
        # Only the target frame is reanchored.
        self.assertEqual(
            [
                element.get(f"{{{ns_draw}}}style-name")
                for element in content.iter(f"{{{ns_draw}}}frame")
            ],
            ["P7OP1", "GR1", "GR2"],
        )

    def test_a_table_style_assignment_lands_on_a_table(self) -> None:
        # This explanation is deliberately a comment, not a docstring, so
        # that a verbose-output presence check still sees ` ... ok` on the
        # test name's own line.
        #
        # Walks the full protocol boundary: plan (deterministic) -> commit
        # (with `expectedPlanSha256`) -> entry-level preservation ->
        # semantic effect. The fixture is **synthetic**, and is a rewrite
        # of `fixtures/corpus/CORPUS-ODT-MIN.odt` rather than hand-written
        # XML: a hand-written one would be blocked by
        # `SOURCE_DOCUMENT_INVALID` before it ever reached the boundary
        # under test.
        #
        # Rebuilding the ZIP preserves each entry's `create_system`: not
        # preserving it would make plan succeed and commit return
        # `OPERATION_POSTCONDITION_FAILED`.
        #
        # `operationVersion` is **7**: a v6 -> v7 bump.
        ns_table = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"

        def table_style(name: str, extra: str, width: str) -> str:
            return (
                f'<style:style style:name="{name}" style:family="table"{extra}>'
                f'<style:table-properties style:width="{width}"/></style:style>'
            )

        def table(name: str, style_name: str) -> str:
            return (
                f'<table:table table:name="{name}" table:style-name="{style_name}">'
                '<table:table-column table:number-columns-repeated="2"/>'
                "<table:table-row>"
                "<table:table-cell><text:p>a</text:p></table:table-cell>"
                "<table:table-cell><text:p>b</text:p></table:table-cell>"
                "</table:table-row></table:table>"
            )

        # `office:text`'s element children: 0 is `text:sequence-decls`, 1
        # is the body paragraph, 2/3/4 are three tables. TB1 is shared by
        # two tables (⇒ clone), TB2 has a single user (⇒ in-place). TB1
        # additionally carries `style:master-page-name` (seen in 86
        # examples in the corpus) and a `style:parent-style-name` pointing
        # at a common style, to pin that clone preserves every field.
        automatic = table_style(
            "TB1",
            ' style:master-page-name="Standard"'
            ' style:parent-style-name="TableCommon"',
            "12cm",
        ) + table_style("TB2", "", "6cm")
        body = (
            '<text:p text:style-name="Standard">lead</text:p>'
            + table("T1", "TB1")
            + table("T2", "TB1")
            + table("T3", "TB2")
        )
        common = (
            '<style:style style:name="TableCommon" style:family="table">'
            '<style:table-properties fo:margin-left="0.2cm"/></style:style>'
        )

        base = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
        with zipfile.ZipFile(base) as archive:
            original = archive.read("content.xml").decode("utf-8")
            original_styles = archive.read("styles.xml").decode("utf-8")
        self.assertIn("<office:automatic-styles/>", original)
        rewritten = original.replace(
            "<office:automatic-styles/>",
            f"<office:automatic-styles>{automatic}</office:automatic-styles>",
            1,
        )
        head = rewritten.index("</text:sequence-decls>") + len("</text:sequence-decls>")
        tail = rewritten.index("</office:text>", head)
        rewritten = rewritten[:head] + body + rewritten[tail:]
        self.assertIn("</office:styles>", original_styles)
        rewritten_styles = original_styles.replace(
            "</office:styles>", f"{common}</office:styles>", 1
        )

        fixture = "SYN-TABLE-HOST.odt"
        target = self.workspace / fixture
        payloads = {"content.xml": rewritten, "styles.xml": rewritten_styles}
        with zipfile.ZipFile(base) as source, zipfile.ZipFile(target, "w") as out:
            for info in source.infolist():
                replacement = payloads.get(info.filename)
                payload = (
                    replacement.encode("utf-8")
                    if replacement is not None
                    else source.read(info.filename)
                )
                written = zipfile.ZipInfo(info.filename, (1980, 1, 1, 0, 0, 0))
                written.compress_type = info.compress_type
                written.create_system = info.create_system
                written.external_attr = info.external_attr
                out.writestr(written, payload)
        source_sha256 = sha256(target)

        def operation(anchor: str, expected: str, key: str, value: str) -> dict:
            return {
                "name": "set_style_properties",
                "operationVersion": 8,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "paragraph-path",
                    "anchor": anchor,
                },
                "arguments": {"styleProperties": [{"propertyKey": key, "propertyValue": value}]},
                "preconditions": {"expectedStyleName": expected},
            }

        # `table:align` is the corpus's most frequent attribute with the
        # `table:` prefix -- if `parse_property_key()`'s prefix table were
        # not extended with `table`, this key would be rejected right at
        # the protocol boundary.
        align = ("style:table-properties/table:align", "margins")

        def plan_status(anchor: str, expected: str) -> tuple[str, dict]:
            response = self.host.invoke(
                self.apply_request(
                    fixture,
                    source_sha256,
                    operation(anchor, expected, *align),
                    "plan",
                )
            )
            self.assertEqual(response.exit_code, 0, response.response)
            status = response.response["result"]["operations"][0]
            self.assertEqual(status["status"], "planned")
            self.assertEqual(status["matchedTarget"], f"paragraph-path:{anchor}")
            self.assertEqual(status["changedPart"], "content.xml")
            return response.response["result"]["planSha256"], status

        # A single-user table: the address is accepted, and the arm is
        # in-place. `mode` is not a response field, so its protocol-boundary
        # witness is the audit hash.
        _, in_place = plan_status("4", "TB2")
        self.assertEqual(
            in_place["replacementValueSha256"],
            hashlib.sha256(b"in-place").hexdigest(),
        )

        # A shared table: must go through clone. Also pins plan determinism.
        plan_sha256, shared = plan_status("2", "TB1")
        self.assertEqual(plan_sha256, plan_status("2", "TB1")[0])
        self.assertEqual(
            shared["replacementValueSha256"],
            hashlib.sha256(b"copy-on-write:P7OP1").hexdigest(),
        )

        # Landing-point fence: `table:table-row`/`table:table-column` are not accepted.
        for anchor in ("2/0", "2/1"):
            refused = self.host.invoke(
                self.apply_request(
                    fixture, source_sha256, operation(anchor, "TB1", *align), "plan"
                )
            )
            self.assertNotEqual(refused.exit_code, 0, anchor)
            self.assertEqual(
                refused.response["error"]["code"],
                "OPERATION_STYLE_TARGET_INVALID",
                anchor,
            )

        # Key allow-list: any element segment other than
        # `style:table-properties`, and any prefix other than the three
        # allowed ones, are both rejected.
        for key in (
            "style:table-properties/svg:width",
            "style:table-cell-properties/fo:border",
        ):
            refused = self.host.invoke(
                self.apply_request(
                    fixture,
                    source_sha256,
                    operation("4", "TB2", key, "1cm"),
                    "plan",
                )
            )
            self.assertNotEqual(refused.exit_code, 0, key)
            self.assertEqual(
                refused.response["error"]["code"],
                "OPERATION_STYLE_KEY_UNSUPPORTED",
                key,
            )

        commit = self.host.invoke(
            self.apply_request(
                fixture,
                source_sha256,
                operation("2", "TB1", *align),
                "commit",
                plan_sha256,
            )
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertTrue(commit.response["result"]["output"]["validation"]["valid"])
        self.assertEqual(commit.response["result"]["operations"][0]["status"], "applied")

        output = self.workspace / "output/result.odt"
        self.assertTrue(output.exists())
        # Entry-level preservation: only the declared content.xml may differ.
        with zipfile.ZipFile(target) as a, zipfile.ZipFile(output) as b:
            self.assertEqual(
                [i.filename for i in a.infolist()], [i.filename for i in b.infolist()]
            )
            for entry in a.infolist():
                if entry.filename.endswith("/"):
                    continue
                same = a.read(entry.filename) == b.read(entry.filename)
                self.assertEqual(same, entry.filename != "content.xml", entry.filename)

        content = part_root(output, "content.xml")

        def table_attr(style: ET.Element, namespace: str, attr: str) -> str | None:
            for child in style:
                if child.tag == f"{{{NS_STYLE}}}table-properties":
                    return child.get(f"{{{namespace}}}{attr}")
            return None

        cow = find_style(content, "P7OP1")
        self.assertIsNotNone(cow)
        self.assertEqual(cow.get(f"{{{NS_STYLE}}}family"), "table")
        # Clone preserves `style:master-page-name` and the original
        # `style:parent-style-name` in full, and does **not** add a parent
        # link to the original automatic style.
        self.assertEqual(cow.get(f"{{{NS_STYLE}}}master-page-name"), "Standard")
        self.assertEqual(cow.get(f"{{{NS_STYLE}}}parent-style-name"), "TableCommon")
        # Deep copy: the original `style:width` is carried over, and the
        # assignment is added on the same properties element.
        self.assertEqual(table_attr(cow, NS_STYLE, "width"), "12cm")
        self.assertEqual(table_attr(cow, ns_table, "align"), "margins")
        # The original definition is unchanged in every field.
        original_definition = find_style(content, "TB1")
        self.assertEqual(
            original_definition.get(f"{{{NS_STYLE}}}master-page-name"), "Standard"
        )
        self.assertEqual(table_attr(original_definition, NS_STYLE, "width"), "12cm")
        self.assertIsNone(table_attr(original_definition, ns_table, "align"))
        # Only the target table is reanchored; the user population is
        # closed by carrier kind, so cells are untouched.
        self.assertEqual(
            [
                element.get(f"{{{ns_table}}}style-name")
                for element in content.iter(f"{{{ns_table}}}table")
            ],
            ["P7OP1", "TB1", "TB2"],
        )
        self.assertEqual(
            [
                element.get(f"{{{ns_table}}}style-name")
                for element in content.iter(f"{{{ns_table}}}table-cell")
            ],
            [None] * 6,
        )

    def test_a_page_layout_assignment_lands_through_the_master_page(self) -> None:
        # This explanation is deliberately a comment, not a docstring, so
        # that a verbose-output presence check still sees ` ... ok` on the
        # test name's own line.
        #
        # Walks the full protocol boundary for `set_page_layout_properties`:
        # plan (deterministic) -> commit (with `expectedPlanSha256`) ->
        # entry-level preservation -> semantic effect. The fixture is
        # **synthetic**, and is a rewrite of
        # `fixtures/corpus/CORPUS-ODT-MIN.odt` rather than hand-written XML:
        # a hand-written one would be blocked by `SOURCE_DOCUMENT_INVALID`
        # before it ever reached the boundary under test.
        #
        # Rebuilding the ZIP preserves each entry's `create_system`, as in
        # `test_a_table_style_assignment_lands_on_a_table`.
        #
        # The fixture's `Mpm1` gains a second master page (=> shared =>
        # copy-on-write) and a second layout `Mpm2` gets a single one
        # (=> in-place), so both arms are exercised against the real binary.
        base = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
        with zipfile.ZipFile(base) as archive:
            original_styles = archive.read("styles.xml").decode("utf-8")
        self.assertIn('<style:page-layout style:name="Mpm1">', original_styles)
        self.assertIn(
            '<style:master-page style:name="Standard" style:page-layout-name="Mpm1"/>',
            original_styles,
        )

        second_layout = (
            '<style:page-layout style:name="Mpm2">'
            '<style:page-layout-properties fo:page-width="21.001cm"'
            ' fo:page-height="29.7cm" style:num-format="1"'
            ' style:print-orientation="portrait" fo:margin-top="3cm"'
            ' fo:margin-bottom="2cm" fo:margin-left="2cm" fo:margin-right="2cm"'
            ' style:writing-mode="lr-tb" style:footnote-max-height="0cm"/>'
            "<style:header-style/><style:footer-style/>"
            "</style:page-layout>"
        )
        extra_masters = (
            '<style:master-page style:name="Shared" style:page-layout-name="Mpm1"/>'
            '<style:master-page style:name="Solo" style:page-layout-name="Mpm2"/>'
        )
        rewritten_styles = original_styles.replace(
            "</office:automatic-styles>", f"{second_layout}</office:automatic-styles>", 1
        ).replace("</office:master-styles>", f"{extra_masters}</office:master-styles>", 1)

        fixture = "SYN-PAGE-LAYOUT-HOST.odt"
        target = self.workspace / fixture
        with zipfile.ZipFile(base) as source, zipfile.ZipFile(target, "w") as out:
            for info in source.infolist():
                payload = (
                    rewritten_styles.encode("utf-8")
                    if info.filename == "styles.xml"
                    else source.read(info.filename)
                )
                written = zipfile.ZipInfo(info.filename, (1980, 1, 1, 0, 0, 0))
                written.compress_type = info.compress_type
                written.create_system = info.create_system
                written.external_attr = info.external_attr
                out.writestr(written, payload)
        source_sha256 = sha256(target)

        grid = "style:page-layout-properties/style:layout-grid-base-height"

        def operation(master: str, expected: str, key: str = grid) -> dict:
            return {
                "name": "set_page_layout_properties",
                "operationVersion": 1,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "master-page-name",
                    "anchor": master,
                },
                "arguments": {
                    "pageLayoutProperties": [
                        {"propertyKey": key, "propertyValue": "0.635cm"}
                    ]
                },
                "preconditions": {"expectedPageLayoutName": expected},
            }

        def plan_status(master: str, expected: str) -> tuple[str, dict]:
            response = self.host.invoke(
                self.apply_request(
                    fixture, source_sha256, operation(master, expected), "plan"
                )
            )
            self.assertEqual(response.exit_code, 0, response.response)
            status = response.response["result"]["operations"][0]
            self.assertEqual(status["status"], "planned")
            self.assertEqual(status["matchedTarget"], f"master-page:{master}")
            self.assertEqual(status["changedPart"], "styles.xml")
            return response.response["result"]["planSha256"], status

        # A layout with one master page: the in-place arm. `mode` is not a
        # response field, so its protocol-boundary witness is the audit hash.
        _, in_place = plan_status("Solo", "Mpm2")
        self.assertEqual(
            in_place["replacementValueSha256"],
            hashlib.sha256(b"in-place").hexdigest(),
        )

        # A shared layout: must go through the clone. Also pins plan determinism.
        plan_sha256, shared = plan_status("Shared", "Mpm1")
        self.assertEqual(plan_sha256, plan_status("Shared", "Mpm1")[0])
        self.assertEqual(
            shared["replacementValueSha256"],
            hashlib.sha256(b"copy-on-write:PL7OP1").hexdigest(),
        )

        # The precondition names the layout the master page carries *now*.
        refused = self.host.invoke(
            self.apply_request(
                fixture, source_sha256, operation("Standard", "Mpm2"), "plan"
            )
        )
        self.assertNotEqual(refused.exit_code, 0)
        self.assertEqual(
            refused.response["error"]["code"],
            "OPERATION_STYLE_PRECONDITION_MISMATCH",
        )

        # Key fence: header/footer properties and a prefix outside fo/style are
        # both outside the *published request schema*, so the Host refuses to
        # send them at all. That is the stronger statement: the fence lives in
        # the schema a caller validates against, not only inside the binary.
        # Both keys below satisfy the generic `stylePropertyKey` pattern that
        # the other style operations use, so this is exercising the narrowing.
        for key in (
            "style:header-footer-properties/fo:min-height",
            "style:page-layout-properties/draw:fill",
        ):
            with self.subTest(key=key):
                with self.assertRaises(ProtocolError) as caught:
                    self.host.invoke(
                        self.apply_request(
                            fixture, source_sha256, operation("Solo", "Mpm2", key), "plan"
                        )
                    )
                self.assertEqual(caught.exception.code, "HOST_REQUEST_SCHEMA_INVALID")

        commit = self.host.invoke(
            self.apply_request(
                fixture,
                source_sha256,
                operation("Shared", "Mpm1"),
                "commit",
                plan_sha256,
            )
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertTrue(commit.response["result"]["output"]["validation"]["valid"])
        self.assertEqual(commit.response["result"]["operations"][0]["status"], "applied")

        output = self.workspace / "output/result.odt"
        self.assertTrue(output.exists())
        # Entry-level preservation: only the declared styles.xml may differ.
        with zipfile.ZipFile(target) as a, zipfile.ZipFile(output) as b:
            self.assertEqual(
                [i.filename for i in a.infolist()], [i.filename for i in b.infolist()]
            )
            for entry in a.infolist():
                if entry.filename.endswith("/"):
                    continue
                same = a.read(entry.filename) == b.read(entry.filename)
                self.assertEqual(same, entry.filename != "styles.xml", entry.filename)

        styles = part_root(output, "styles.xml")

        def layout_named(name: str) -> ET.Element | None:
            for element in styles.iter(f"{{{NS_STYLE}}}page-layout"):
                if element.get(f"{{{NS_STYLE}}}name") == name:
                    return element
            return None

        def layout_attr(layout: ET.Element, namespace: str, attr: str) -> str | None:
            for child in layout:
                if child.tag == f"{{{NS_STYLE}}}page-layout-properties":
                    return child.get(f"{{{namespace}}}{attr}")
            return None

        clone = layout_named("PL7OP1")
        self.assertIsNotNone(clone)
        self.assertEqual(layout_attr(clone, NS_STYLE, "layout-grid-base-height"), "0.635cm")
        # Deep copy: the original's page size and header/footer styles came along.
        self.assertEqual(layout_attr(clone, NS_FO, "page-width"), "21.001cm")
        self.assertEqual(
            [child.tag for child in clone],
            [
                f"{{{NS_STYLE}}}page-layout-properties",
                f"{{{NS_STYLE}}}header-style",
                f"{{{NS_STYLE}}}footer-style",
            ],
        )
        # The shared definition is untouched.
        original = layout_named("Mpm1")
        self.assertIsNone(layout_attr(original, NS_STYLE, "layout-grid-base-height"))
        self.assertEqual(layout_attr(original, NS_FO, "margin-top"), "2cm")
        # Only the addressed master page moved.
        self.assertEqual(
            {
                element.get(f"{{{NS_STYLE}}}name"): element.get(
                    f"{{{NS_STYLE}}}page-layout-name"
                )
                for element in styles.iter(f"{{{NS_STYLE}}}master-page")
            },
            {"Standard": "Mpm1", "Shared": "PL7OP1", "Solo": "Mpm2"},
        )


if __name__ == "__main__":
    unittest.main()
