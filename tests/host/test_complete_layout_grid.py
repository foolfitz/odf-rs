# SPDX-License-Identifier: MIT OR Apache-2.0
"""Host coverage for complete_layout_grid v1."""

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
REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())
VERSION = next(
    entry["operationVersion"]
    for entry in REGISTRY["repairOperations"]
    if entry["name"] == "complete_layout_grid" and entry.get("production")
)
OFFICE = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
STYLE = "urn:oasis:names:tc:opendocument:xmlns:style:1.0"
FO = "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_document(path: pathlib.Path) -> None:
    content = f'''<?xml version="1.0"?><office:document-content xmlns:office="{OFFICE}" office:version="1.3"><office:body><office:text/></office:body></office:document-content>'''
    styles = f'''<?xml version="1.0"?><office:document-styles xmlns:office="{OFFICE}" xmlns:style="{STYLE}" xmlns:fo="{FO}" office:version="1.3"><office:automatic-styles><style:page-layout style:name="page"><style:page-layout-properties style:layout-grid-mode="both" style:layout-grid-lines="36" fo:page-height="792pt" fo:margin-top="72pt" fo:margin-bottom="72pt"/><style:header-style><style:header-footer-properties fo:min-height="12pt"/></style:header-style><style:footer-style><style:header-footer-properties fo:min-height="6pt"/></style:footer-style></style:page-layout></office:automatic-styles></office:document-styles>'''
    manifest = f'''<?xml version="1.0"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.3"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/><manifest:file-entry manifest:full-path="styles.xml" manifest:media-type="text/xml"/></manifest:manifest>'''
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            zipfile.ZipInfo("mimetype"),
            "application/vnd.oasis.opendocument.text",
            compress_type=zipfile.ZIP_STORED,
        )
        archive.writestr("content.xml", content, compress_type=zipfile.ZIP_DEFLATED)
        archive.writestr("styles.xml", styles, compress_type=zipfile.ZIP_DEFLATED)
        archive.writestr("META-INF/manifest.xml", manifest, compress_type=zipfile.ZIP_DEFLATED)


class CompleteLayoutGridHostTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build odf-tool before running host tests")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-grid-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def request(self, mode: str, plan: str | None = None) -> dict:
        request = {
            "protocolVersion": 1,
            "requestId": f"grid-{mode}",
            "action": "repair",
            "source": "source.odt",
            "expectedSourceSha256": digest(self.workspace / "source.odt"),
            "output": "output/fixed.odt",
            "operations": [{
                "name": "complete_layout_grid",
                "operationVersion": VERSION,
                "target": {"documentFamily": "text", "scope": "document"},
                "arguments": {},
            }],
            "options": {"validationProfile": "extended-odf", "mode": mode},
        }
        if plan is not None:
            request["expectedPlanSha256"] = plan
        return request

    def test_plan_commit_writes_the_derived_pitch(self) -> None:
        write_document(self.workspace / "source.odt")
        plan = self.host.invoke(self.request("plan"))
        self.assertEqual(plan.exit_code, 0, plan.response)
        self.assertEqual(plan.response["result"]["operations"][0]["metric"], {
            "name": "incompleteTextGridDeclarations",
            "direction": "decreasing",
            "before": 1,
            "after": 0,
        })
        commit = self.host.invoke(self.request("commit", plan.response["result"]["planSha256"]))
        self.assertEqual(commit.exit_code, 0, commit.response)
        with zipfile.ZipFile(self.workspace / "output/fixed.odt") as archive:
            styles = ET.fromstring(archive.read("styles.xml"))
        properties = styles.find(f".//{{{STYLE}}}page-layout-properties")
        self.assertEqual(properties.get(f"{{{STYLE}}}layout-grid-base-height"), "17.50pt")
        self.assertEqual(properties.get(f"{{{STYLE}}}layout-grid-ruby-height"), "0pt")
        self.assertEqual(properties.get(f"{{{STYLE}}}layout-grid-mode"), "both")


if __name__ == "__main__":
    unittest.main()
