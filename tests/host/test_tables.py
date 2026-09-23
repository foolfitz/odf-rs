# SPDX-License-Identifier: MIT OR Apache-2.0
"""Host tests for the read-only `tables` action.

Every request goes through `RustToolHost.invoke()`, which validates the
request and the tool's response against the pinned protocol schemas, so a
grid that does not match the published shape fails here as
`HOST_RESPONSE_SCHEMA_INVALID`.
"""
import hashlib
import os
import pathlib
import shutil
import tempfile
import unittest
import zipfile

from odf_rs_host import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
PROJECTION_FIXTURES = ROOT / "fixtures/projection"

NAMESPACES = " ".join(
    f'xmlns:{prefix}="{uri}"'
    for prefix, uri in (
        ("office", "urn:oasis:names:tc:opendocument:xmlns:office:1.0"),
        ("style", "urn:oasis:names:tc:opendocument:xmlns:style:1.0"),
        ("text", "urn:oasis:names:tc:opendocument:xmlns:text:1.0"),
        ("table", "urn:oasis:names:tc:opendocument:xmlns:table:1.0"),
    )
)
MEDIA_TYPES = {
    "text": "application/vnd.oasis.opendocument.text",
    "presentation": "application/vnd.oasis.opendocument.presentation",
}

# A two-column table: a header row, a row span with its covered cell, a
# nested table in the last anchor, and a width resolved through a parent style.
MERGED_TABLE = (
    '<text:p>intro</text:p>'
    '<table:table table:name="Merged" table:style-name="T1">'
    '<table:table-column table:number-columns-repeated="2"/>'
    '<table:table-header-rows><table:table-row>'
    '<table:table-cell table:number-columns-spanned="2"><text:p>  申辦   事項 </text:p></table:table-cell>'
    '<table:covered-table-cell/>'
    '</table:table-row></table:table-header-rows>'
    '<table:table-row>'
    '<table:table-cell table:number-rows-spanned="2"><text:p>a<text:s text:c="2"/>b</text:p></table:table-cell>'
    '<table:table-cell><text:p>one</text:p><text:p>two</text:p></table:table-cell>'
    '</table:table-row>'
    '<table:table-row><table:covered-table-cell/>'
    '<table:table-cell><table:table table:name="Inner"><table:table-row>'
    '<table:table-cell><text:p>inner</text:p></table:table-cell>'
    '</table:table-row></table:table></table:table-cell>'
    '</table:table-row>'
    '</table:table>'
)
AUTOMATIC_STYLES = (
    '<style:style style:name="T1" style:family="table" style:parent-style-name="Wide"/>'
)
COMMON_STYLES = (
    '<style:style style:name="Wide" style:family="table">'
    '<style:table-properties style:width="17cm"/></style:style>'
)


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_document(
    path: pathlib.Path,
    body: str,
    *,
    family: str = "text",
    automatic: str = "",
    common: str = "",
) -> None:
    content = (
        f'<?xml version="1.0" encoding="UTF-8"?><office:document-content {NAMESPACES} office:version="1.3">'
        f"<office:automatic-styles>{automatic}</office:automatic-styles>"
        f"<office:body><office:{family}>{body}</office:{family}></office:body></office:document-content>"
    )
    styles = (
        f'<?xml version="1.0" encoding="UTF-8"?><office:document-styles {NAMESPACES} office:version="1.3">'
        f"<office:styles>{common}</office:styles></office:document-styles>"
    )
    media_type = MEDIA_TYPES[family]
    manifest = (
        '<?xml version="1.0" encoding="UTF-8"?><manifest:manifest '
        'xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.3">'
        f'<manifest:file-entry manifest:full-path="/" manifest:media-type="{media_type}"/>'
        '<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>'
        '<manifest:file-entry manifest:full-path="styles.xml" manifest:media-type="text/xml"/>'
        "</manifest:manifest>"
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(zipfile.ZipInfo("mimetype"), media_type, compress_type=zipfile.ZIP_STORED)
        archive.writestr("content.xml", content, compress_type=zipfile.ZIP_DEFLATED)
        archive.writestr("styles.xml", styles, compress_type=zipfile.ZIP_DEFLATED)
        archive.writestr("META-INF/manifest.xml", manifest, compress_type=zipfile.ZIP_DEFLATED)


class TablesProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-tables-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def request(self, source: str, action: str = "tables", options: dict | None = None) -> dict:
        return {
            "protocolVersion": 1,
            "requestId": f"tables-host-{action}",
            "action": action,
            "source": source,
            "expectedSourceSha256": sha256(self.workspace / source),
            "options": {} if options is None else options,
        }

    def tables(self, source: str, options: dict | None = None):
        return self.host.invoke(self.request(source, options=options))

    def test_every_table_is_returned_as_a_grid_in_document_order(self) -> None:
        write_document(
            self.workspace / "doc.odt",
            MERGED_TABLE,
            automatic=AUTOMATIC_STYLES,
            common=COMMON_STYLES,
        )
        before = sorted(path.name for path in self.workspace.iterdir())
        result = self.tables("doc.odt")
        self.assertEqual(result.exit_code, 0, result.response)
        response = result.response
        self.assertEqual(response["status"], "success")
        self.assertEqual(response["action"], "tables")
        grids = response["result"]
        self.assertEqual(grids["kind"], "tables")
        self.assertEqual(grids["stats"], {"tableCount": 2})
        self.assertEqual(grids["window"], {"offset": 0, "returnedTableCount": 2})
        outer, inner = grids["tables"]
        self.assertEqual(
            {key: outer[key] for key in ("address", "name", "width", "rowCount", "columnCount")},
            {"address": "1", "name": "Merged", "width": "17cm", "rowCount": 3, "columnCount": 2},
        )
        self.assertEqual(outer["rows"], [{"header": True}, {}, {}])
        self.assertEqual(
            outer["cells"],
            [
                {"row": 1, "col": 1, "rowSpan": 1, "colSpan": 2, "text": "申辦 事項"},
                {"row": 1, "col": 2, "coveredBy": {"row": 1, "col": 1}},
                {"row": 2, "col": 1, "rowSpan": 2, "colSpan": 1, "text": "a  b"},
                {"row": 2, "col": 2, "rowSpan": 1, "colSpan": 1, "text": "one\ntwo"},
                {"row": 3, "col": 1, "coveredBy": {"row": 2, "col": 1}},
                {
                    "row": 3,
                    "col": 2,
                    "rowSpan": 1,
                    "colSpan": 1,
                    "text": "",
                    "tables": ["1/3/1/0"],
                },
            ],
        )
        self.assertEqual(inner["address"], "1/3/1/0")
        self.assertEqual(inner["parent"], {"address": "1", "row": 3, "col": 2})
        self.assertEqual(
            inner["cells"], [{"row": 1, "col": 1, "rowSpan": 1, "colSpan": 1, "text": "inner"}]
        )
        after = sorted(path.name for path in self.workspace.iterdir())
        self.assertEqual(after, before, "a read-only action writes nothing")

    def test_the_read_contract_stamp_matches_the_advertisement(self) -> None:
        write_document(self.workspace / "doc.odt", MERGED_TABLE)
        advertised = self.host.invoke(self.request("doc.odt", action="inspect")).response
        capabilities = advertised["result"]["capabilities"]
        self.assertIn("tables", capabilities["actions"])
        stamp = self.tables("doc.odt").response["result"]["readContractVersion"]
        self.assertEqual(stamp, capabilities["readContracts"]["tables"])

    def test_addresses_filter_and_offset_page_over_tables(self) -> None:
        body = "".join(
            f'<table:table table:name="T{index}"><table:table-row><table:table-cell/>'
            "</table:table-row></table:table>"
            for index in range(3)
        )
        write_document(self.workspace / "doc.odt", body)
        filtered = self.tables("doc.odt", {"addresses": ["2", "0"]}).response["result"]
        self.assertEqual([table["name"] for table in filtered["tables"]], ["T0", "T2"])
        self.assertEqual(filtered["stats"], {"tableCount": 3})
        paged = self.tables("doc.odt", {"offset": 1}).response["result"]
        self.assertEqual([table["name"] for table in paged["tables"]], ["T1", "T2"])
        self.assertEqual(paged["window"], {"offset": 1, "returnedTableCount": 2})
        past_end = self.tables("doc.odt", {"offset": 5}).response["result"]
        self.assertEqual(past_end["tables"], [])

        missing = self.tables("doc.odt", {"addresses": ["0", "3"]})
        self.assertEqual(missing.exit_code, 3)
        self.assertEqual(missing.response["error"]["code"], "PROJECTION_ADDRESS_NOT_FOUND")

    def test_a_structural_conflict_fails_the_whole_request(self) -> None:
        body = (
            '<table:table><table:table-row><table:table-cell table:number-columns-spanned="2"/>'
            "<table:table-cell/></table:table-row></table:table>"
            "<table:table><table:table-row><table:table-cell/></table:table-row></table:table>"
        )
        write_document(self.workspace / "doc.odt", body)
        result = self.tables("doc.odt")
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(
            result.response["error"],
            {
                "code": "TABLE_GRID_CONFLICT",
                "category": "document",
                "message": "Table 0 has a grid conflict (cell-under-span) at row 1, column 2",
                "retryable": False,
            },
        )

    def test_the_position_limit_is_a_resource_failure(self) -> None:
        body = (
            '<table:table><table:table-row table:number-rows-repeated="1000000000">'
            '<table:table-cell table:number-columns-repeated="1000"/></table:table-row></table:table>'
        )
        write_document(self.workspace / "doc.odt", body)
        result = self.tables("doc.odt")
        self.assertEqual(result.exit_code, 4)
        self.assertEqual(result.response["error"]["code"], "TABLE_GRID_EXCEEDS_LIMIT")
        self.assertEqual(result.response["error"]["category"], "resource")
        self.assertEqual(
            result.response["error"]["message"], "Table 0 has more than 100000 grid positions"
        )

    def test_only_text_documents_are_read(self) -> None:
        write_document(self.workspace / "doc.odp", "", family="presentation")
        result = self.tables("doc.odp")
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(result.response["error"]["code"], "PROJECTION_SOURCE_UNSUPPORTED")

    def test_a_document_project_refuses_still_yields_its_tables(self) -> None:
        shutil.copyfile(
            PROJECTION_FIXTURES / "PROJECTION-COLUMN-DEFAULT.odt", self.workspace / "doc.odt"
        )
        refused = self.host.invoke(self.request("doc.odt", action="project"))
        self.assertEqual(refused.response["error"]["code"], "PROJECTION_SOURCE_UNSUPPORTED")
        result = self.tables("doc.odt")
        self.assertEqual(result.exit_code, 0, result.response)
        self.assertEqual(
            [table["name"] for table in result.response["result"]["tables"]],
            ["樣式表", "T-DEFAULT"],
        )


if __name__ == "__main__":
    unittest.main()
