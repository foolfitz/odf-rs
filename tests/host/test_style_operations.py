# SPDX-License-Identifier: MIT OR Apache-2.0
"""ADR-0020 §2.5：樣式操作的 host 測試與 EXP-P7-004 五案回歸 gate。

每案走完整 protocol 流程：plan（決定性）→ 竄改 planSha256 的 commit（必須
拒絕）→ 正確 commit → entry 層級保留（O-1）→ 目標語意效果（O-3 的針對性
斷言；完整投影 differ 見已封存的 EXP-P7-004）→ strict-odf 驗證（O-2）。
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

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(
    os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool")
)
CORPUS = ROOT / "fixtures/p7/corpus"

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
            self.fail("先建置 odf-tool binary")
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
        """共通流程；回傳（source path, output path, commit response）。"""
        source_sha256 = self.stage_fixture(fixture)

        plan_a = self.host.invoke(
            self.apply_request(fixture, source_sha256, operation, "plan")
        )
        self.assertEqual(plan_a.exit_code, 0, plan_a.response)
        plan_b = self.host.invoke(
            self.apply_request(fixture, source_sha256, operation, "plan")
        )
        plan_sha256 = plan_a.response["result"]["planSha256"]
        # plan 決定性
        self.assertEqual(plan_sha256, plan_b.response["result"]["planSha256"])
        status = plan_a.response["result"]["operations"][0]
        self.assertEqual(status["status"], "planned")
        self.assertIn(status["changedPart"], changed_parts)

        # 竄改 planSha256 必須被拒絕且不產生輸出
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

        # O-1：entry 層級保留——僅宣告的 part 允許不同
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
                    self.assertFalse(same, f"{x.filename} 宣告重寫卻無變化")
                else:
                    self.assertTrue(same, f"{x.filename} 未宣告卻被改動")
        return source, output

    def test_c1_in_place_set_on_unshared_automatic_style(self) -> None:
        operation = {
            "name": "set_style_properties",
            "operationVersion": 7,
            "target": {
                "documentFamily": "text",
                "anchorType": "paragraph-path",
                "anchor": "1",
            },
            "arguments": {
                "propertyKey": "style:paragraph-properties/fo:text-align",
                "propertyValue": "left",
            },
            "preconditions": {"expectedStyleName": "P1"},
        }
        source, output = self.run_case(
            "P7-ODT-AUTOMATIC.odt", operation, {"content.xml"}
        )
        content = part_root(output, "content.xml")
        style = find_style(content, "P1")
        self.assertEqual(style_attr(style, "paragraph-properties", "text-align"), "left")
        # 原地改：不得產生 CoW 樣式，錨定不變
        self.assertIsNone(find_style(content, "P7OP1"))
        self.assertEqual(paragraph_style_names(source), paragraph_style_names(output))

    def test_c2_copy_on_write_on_shared_common_style(self) -> None:
        operation = {
            "name": "set_style_properties",
            "operationVersion": 7,
            "target": {
                "documentFamily": "text",
                "anchorType": "paragraph-path",
                "anchor": "1",
            },
            "arguments": {
                "propertyKey": "style:text-properties/fo:font-weight",
                "propertyValue": "bold",
            },
            "preconditions": {"expectedStyleName": "Standard"},
        }
        source, output = self.run_case(
            "P7-ODT-STYLE-CHAIN.odt", operation, {"content.xml"}
        )
        content = part_root(output, "content.xml")
        cow = find_style(content, "P7OP1")
        self.assertIsNotNone(cow)
        self.assertEqual(cow.get(f"{{{NS_STYLE}}}parent-style-name"), "Standard")
        self.assertEqual(style_attr(cow, "text-properties", "font-weight"), "bold")
        before = paragraph_style_names(source)
        after = paragraph_style_names(output)
        # 僅位址 1 重錨定；其他節點（含另一個 Standard 使用者）不動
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
            "P7-ODT-STYLE-CHAIN.odt", operation, {"styles.xml"}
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
            "P7-ODT-CONVERTED-LIKE.odt", operation, {"content.xml"}
        )
        content = part_root(output, "content.xml")
        self.assertEqual(paragraph_style_names(output)[2], "P1")
        # 去重只改參照；P2 定義保留（樣式刪除不在 v1 範圍）
        self.assertIsNotNone(find_style(content, "P2"))

    def test_c5_style_mode_updates_all_users(self) -> None:
        operation = {
            "name": "set_style_properties",
            "operationVersion": 7,
            "target": {
                "documentFamily": "text",
                "anchorType": "style-name",
                "anchor": "Quotation",
            },
            "arguments": {
                "propertyKey": "style:paragraph-properties/fo:margin-left",
                "propertyValue": "1.5cm",
            },
            "preconditions": {"expectedStyleName": "Quotation"},
        }
        _, output = self.run_case(
            "P7-ODT-AUTOMATIC.odt", operation, {"styles.xml"}
        )
        styles = part_root(output, "styles.xml")
        quotation = find_style(styles, "Quotation")
        self.assertEqual(
            style_attr(quotation, "paragraph-properties", "margin-left"), "1.5cm"
        )

    def test_precondition_mismatch_is_fail_closed(self) -> None:
        fixture = "P7-ODT-AUTOMATIC.odt"
        source_sha256 = self.stage_fixture(fixture)
        operation = {
            "name": "set_style_properties",
            "operationVersion": 7,
            "target": {
                "documentFamily": "text",
                "anchorType": "paragraph-path",
                "anchor": "1",
            },
            "arguments": {
                "propertyKey": "style:paragraph-properties/fo:text-align",
                "propertyValue": "left",
            },
            "preconditions": {"expectedStyleName": "不是這個樣式"},
        }
        plan = self.host.invoke(
            self.apply_request(fixture, source_sha256, operation, "plan")
        )
        self.assertNotEqual(plan.exit_code, 0)
        self.assertEqual(
            plan.response["error"]["code"], "OPERATION_STYLE_PRECONDITION_MISMATCH"
        )

    def test_儲存格位址被set_style_properties接受(self) -> None:
        # ADR-0092 §4.13 第 1 條逐字指名之 host 測試；以 `#` 註解而非 docstring
        # 記述，使「測試名那一行出現 `... ok`」的 verbose 存在性檢查仍看得見它。
        #
        # 走完整 protocol 邊界：plan（決定性）→ commit → entry 層級保留 →
        # 語意效果。fixture 是**合成**的（ADR-0092 §2.8），且是
        # `fixtures/corpus/CORPUS-ODT-MIN.odt` 的重寫而非手寫的 content.xml：
        # 手寫者會先被 `SOURCE_DOCUMENT_INVALID` 擋在受測圍欄之前。
        #
        # `operationVersion` 為 **4**：ADR-0092 §2.5 之 v3 → v4 升版。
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

        # `office:text` 的元素子節點：0 是 `text:sequence-decls`、1 是本文段落、
        # 2 是表格；表格下 0／1 為欄、2／3 為列。故共用儲存格在 `2/2/0`，
        # 單一使用者儲存格在 `2/3/0`。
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
                "operationVersion": 7,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "paragraph-path",
                    "anchor": anchor,
                },
                "arguments": {
                    "propertyKey": "style:table-cell-properties/fo:background-color",
                    "propertyValue": "#ffff00",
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

        # 單一使用者的儲存格：位址被受理，且臂是 in-place。`mode` 不是回應
        # 欄位（ADR-0092 §2.3 第 3 點），其 protocol 邊界見證是 audit hash。
        _, in_place = plan_status("2/3/0", "CE2")
        self.assertEqual(
            in_place["replacementValueSha256"],
            hashlib.sha256(b"in-place").hexdigest(),
        )

        # 共用的儲存格：必走 clone。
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
        # entry 層級保留：只有宣告的 content.xml 允許不同。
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
        # clone 而非 parent 連結（ADR-0092 §2.3 第 1 點）。
        self.assertIsNone(cow.get(f"{{{NS_STYLE}}}parent-style-name"))
        self.assertEqual(
            style_attr(cow, "table-cell-properties", "background-color"), "#ffff00"
        )
        # 原定義未改，且只有目標儲存格重錨定。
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

    def test_同名重複之儲存格目標回OPERATION_TARGET_AMBIGUOUS(self) -> None:
        # ADR-0093 §4.14 逐字指名之 host 測試；以 `#` 註解而非 docstring 記述，
        # 使「測試名那一行出現 `... ok`」的 verbose 存在性檢查仍看得見它。
        #
        # §2.6 第 1 列在 protocol 邊界上的見證：`content.xml` 的
        # `office:automatic-styles` 內同 family 同名 `style:style` 有兩個時，
        # `set_style_properties` 回公開碼 `OPERATION_TARGET_AMBIGUOUS`
        # （odf-core 的內部碼 `TARGET_DUPLICATE` 由 `engine.rs` 既有臂對映，
        # engine 零改動）、不產生輸出、來源未動。
        #
        # **不附 `diagnostics[]`**（§2.2 第 3 點、§2.9「不新增回應欄位」）：
        # 兩個模式各查一次那個維度，plan 與 commit 皆然。
        #
        # fixture 是**合成**的（§2.8），且是 `fixtures/corpus/CORPUS-ODT-MIN.odt`
        # 的重寫而非手寫的 content.xml：手寫者會先被 `SOURCE_DOCUMENT_INVALID`
        # 擋在受測圍欄之前。
        #
        # `operationVersion` 為 **5**：ADR-0093 §2.5 之 v4 → v5 升版。
        table_ns = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"

        def cell_style(name: str, background: str) -> str:
            return (
                f'<style:style style:name="{name}" style:family="table-cell">'
                f'<style:table-cell-properties fo:background-color="{background}"/>'
                "</style:style>"
            )

        # CE1 有**兩個**同 family 同名定義（內容相異）；CE2 只有一個。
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

        # `office:text` 的元素子節點：0 是 `text:sequence-decls`、1 是本文段落、
        # 2 是表格；表格下 0／1 為欄、2／3 為列。故重複名的儲存格在 `2/2/0`，
        # 唯一解析的儲存格在 `2/3/0`。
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

        # 來源確實帶兩個同名定義——否則下面的拒絕可能只是別的理由。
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
                "operationVersion": 7,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "paragraph-path",
                    "anchor": anchor,
                },
                "arguments": {
                    "propertyKey": "style:table-cell-properties/fo:background-color",
                    "propertyValue": "#ffff00",
                },
                "preconditions": {"expectedStyleName": expected},
            }

        # `plan` 先跑：`applyCommitRequest` 要求 `expectedPlanSha256`（既有
        # schema，與本 ADR 無關），故 commit 的請求必須帶一個 plan 雜湊。本案的
        # plan **被拒**，回應裡沒有 `result.planSha256` 可串接，因此 commit 沿用
        # `run_case()` 竄改步的同一形（同一個 `"0" * 64` 字面、同一個參數位置）。
        # 這使斷言更強而非更弱：拒絕必須發生在 plan 雜湊比對**之前**，否則此處
        # 會得到 `PLAN_HASH_MISMATCH`。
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
            # §2.2 第 3 點：不附 `diagnostics[]`。
            self.assertEqual(response.response.get("diagnostics", []), [], mode)
            self.assertFalse(output.exists(), mode)
        # 來源逐 byte 未動。
        self.assertEqual(sha256(target), source_sha256)

        # 綠側（`BD-7`）：同一份來源上，唯一解析的儲存格仍被受理——拒的是那個
        # 名字，不是這份文件、不是這個版本字面。
        planned = self.host.invoke(
            self.apply_request(fixture, source_sha256, operation("2/3/0", "CE2"), "plan")
        )
        self.assertEqual(planned.exit_code, 0, planned.response)
        status = planned.response["result"]["operations"][0]
        self.assertEqual(status["status"], "planned")
        self.assertEqual(status["matchedTarget"], "paragraph-path:2/3/0")
        self.assertEqual(status["changedPart"], "content.xml")

    def test_frame落點之graphic樣式指派(self) -> None:
        # ADR-0094 §4.14 逐字指名之 host 測試；以 `#` 註解而非 docstring 記述，
        # 使「測試名那一行出現 `... ok`」的 verbose 存在性檢查仍看得見它。
        #
        # 走完整 protocol 邊界：plan（決定性）→ commit（帶 `expectedPlanSha256`）
        # → entry 層級保留 → 語意效果。fixture 是**合成**的（§2.8），且是
        # `fixtures/corpus/CORPUS-ODT-MIN.odt` 的重寫而非手寫的 XML：手寫者會先
        # 被 `SOURCE_DOCUMENT_INVALID` 擋在受測圍欄之前。
        #
        # 重建 ZIP 時逐項保留 `create_system`：不保留會使 plan 成功而 commit 回
        # `OPERATION_POSTCONDITION_FAILED`。
        #
        # `operationVersion` 為 **6**：§2.5 之 v5 → v6。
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

        # `office:text` 的元素子節點：0 是 `text:sequence-decls`、1 是本文段落；
        # 三個 frame 掛在該段落之下，故位址是 `1/0`／`1/1`／`1/2`。
        # GR1 被兩個 frame 共用（⇒ clone），GR2 只有一個使用者（⇒ in-place）。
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
                "operationVersion": 7,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "paragraph-path",
                    "anchor": anchor,
                },
                "arguments": {
                    # `style:` 前綴的環繞屬性——§6.1 的頭條能力就在這個鍵上。
                    "propertyKey": "style:graphic-properties/style:wrap",
                    "propertyValue": "parallel",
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

        # 單一使用者的 frame：位址被受理，且臂是 in-place。`mode` 不是回應欄位
        # （§2.3 第 4 點），其 protocol 邊界見證是 audit hash。
        _, in_place = plan_status("1/2", "GR2")
        self.assertEqual(
            in_place["replacementValueSha256"],
            hashlib.sha256(b"in-place").hexdigest(),
        )

        # 共用的 frame：必走 clone。plan 決定性一併釘。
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
        # entry 層級保留：只有宣告的 content.xml 允許不同。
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
        # clone 保留原 `style:parent-style-name`，且**不**新增指向原自動樣式者。
        self.assertEqual(cow.get(f"{{{NS_STYLE}}}parent-style-name"), "Graphics")
        # 深複製：原有的 `draw:fill` 隨之保留，指派加在同一個屬性元素上。
        self.assertEqual(graphic_attr(cow, ns_draw, "fill"), "solid")
        self.assertEqual(graphic_attr(cow, NS_STYLE, "wrap"), "parallel")
        # 原定義逐項未改。
        original_definition = find_style(content, "GR1")
        self.assertEqual(
            original_definition.get(f"{{{NS_STYLE}}}parent-style-name"), "Graphics"
        )
        self.assertEqual(graphic_attr(original_definition, ns_draw, "fill"), "solid")
        self.assertIsNone(graphic_attr(original_definition, NS_STYLE, "wrap"))
        # 只有目標 frame 重錨定。
        self.assertEqual(
            [
                element.get(f"{{{ns_draw}}}style-name")
                for element in content.iter(f"{{{ns_draw}}}frame")
            ],
            ["P7OP1", "GR1", "GR2"],
        )

    def test_table落點之table樣式指派(self) -> None:
        # ADR-0095 §4.14 逐字指名之 host 測試；以 `#` 註解而非 docstring 記述，
        # 使「測試名那一行出現 `... ok`」的 verbose 存在性檢查仍看得見它。
        #
        # 走完整 protocol 邊界：plan（決定性）→ commit（帶 `expectedPlanSha256`）
        # → entry 層級保留 → 語意效果。fixture 是**合成**的（§2.8），且是
        # `fixtures/corpus/CORPUS-ODT-MIN.odt` 的重寫而非手寫的 XML：手寫者會先
        # 被 `SOURCE_DOCUMENT_INVALID` 擋在受測圍欄之前。
        #
        # 重建 ZIP 時逐項保留 `create_system`：不保留會使 plan 成功而 commit 回
        # `OPERATION_POSTCONDITION_FAILED`。
        #
        # `operationVersion` 為 **7**：§2.5 之 v6 → v7。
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

        # `office:text` 的元素子節點：0 是 `text:sequence-decls`、1 是本文段落、
        # 2／3／4 是三個表格。TB1 被兩個表格共用（⇒ clone）、TB2 只有一個
        # 使用者（⇒ in-place）。TB1 另帶 `style:master-page-name`（母體 86 例）
        # 與指向 common style 的 `style:parent-style-name`，以釘 clone 之逐項保留。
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
                "operationVersion": 7,
                "target": {
                    "documentFamily": "text",
                    "anchorType": "paragraph-path",
                    "anchor": anchor,
                },
                "arguments": {"propertyKey": key, "propertyValue": value},
                "preconditions": {"expectedStyleName": expected},
            }

        # `table:align` 是母體最頻之屬性、`table:` 前綴——`parse_property_key()`
        # 的前綴表若未擴 `table`，本鍵於協定邊界即被拒（§2.4 第 2 點）。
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

        # 單一使用者的表格：位址被受理，且臂是 in-place。`mode` 不是回應欄位
        # （§2.3 第 3 點），其 protocol 邊界見證是 audit hash。
        _, in_place = plan_status("4", "TB2")
        self.assertEqual(
            in_place["replacementValueSha256"],
            hashlib.sha256(b"in-place").hexdigest(),
        )

        # 共用的表格：必走 clone。plan 決定性一併釘。
        plan_sha256, shared = plan_status("2", "TB1")
        self.assertEqual(plan_sha256, plan_status("2", "TB1")[0])
        self.assertEqual(
            shared["replacementValueSha256"],
            hashlib.sha256(b"copy-on-write:P7OP1").hexdigest(),
        )

        # 落點圍欄：`table:table-row`／`table:table-column` 不受理（§2.6 第 1 列）。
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

        # 鍵白名單：`style:table-properties` 以外之元素段與三前綴以外之前綴皆拒。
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
        # entry 層級保留：只有宣告的 content.xml 允許不同。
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
        # clone 逐項保留 `style:master-page-name` 與原 `style:parent-style-name`，
        # 且**不**新增指向原自動樣式的 parent。
        self.assertEqual(cow.get(f"{{{NS_STYLE}}}master-page-name"), "Standard")
        self.assertEqual(cow.get(f"{{{NS_STYLE}}}parent-style-name"), "TableCommon")
        # 深複製：原有的 `style:width` 隨之保留，指派加在同一個屬性元素上。
        self.assertEqual(table_attr(cow, NS_STYLE, "width"), "12cm")
        self.assertEqual(table_attr(cow, ns_table, "align"), "margins")
        # 原定義逐項未改。
        original_definition = find_style(content, "TB1")
        self.assertEqual(
            original_definition.get(f"{{{NS_STYLE}}}master-page-name"), "Standard"
        )
        self.assertEqual(table_attr(original_definition, NS_STYLE, "width"), "12cm")
        self.assertIsNone(table_attr(original_definition, ns_table, "align"))
        # 只有目標表格重錨定；使用者母體以載體種類封閉，故儲存格未被動到。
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

if __name__ == "__main__":
    unittest.main()
