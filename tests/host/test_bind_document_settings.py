# SPDX-License-Identifier: MIT OR Apache-2.0
"""Host coverage for bind_document_settings v1."""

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
    if entry["name"] == "bind_document_settings" and entry.get("production")
)
OFFICE = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
CONFIG = "urn:oasis:names:tc:opendocument:xmlns:config:1.0"
OOO = "http://openoffice.org/2004/office"


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_document(path: pathlib.Path, *, include_settings: bool = True) -> None:
    content = f'''<?xml version="1.0"?><office:document-content xmlns:office="{OFFICE}" office:version="1.3"><office:body><office:text/></office:body></office:document-content>'''
    styles = f'''<?xml version="1.0"?><office:document-styles xmlns:office="{OFFICE}" office:version="1.3"><office:styles/></office:document-styles>'''
    settings = f'''<?xml version="1.0"?><office:document-settings xmlns:office="{OFFICE}" xmlns:config="{CONFIG}" office:version="1.3"><office:settings><office:script-data office:language="keep">payload</office:script-data></office:settings></office:document-settings>'''
    parts = {"content.xml": content, "styles.xml": styles}
    if include_settings:
        parts["settings.xml"] = settings
    entries = "".join(
        f'<manifest:file-entry manifest:full-path="{name}" manifest:media-type="text/xml"/>'
        for name in parts
    )
    manifest = f'''<?xml version="1.0"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.3"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/>{entries}</manifest:manifest>'''
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            zipfile.ZipInfo("mimetype"),
            "application/vnd.oasis.opendocument.text",
            compress_type=zipfile.ZIP_STORED,
        )
        for name, value in parts.items():
            archive.writestr(name, value, compress_type=zipfile.ZIP_DEFLATED)
        archive.writestr("META-INF/manifest.xml", manifest, compress_type=zipfile.ZIP_DEFLATED)


class BindDocumentSettingsHostTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build odf-tool before running host tests")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-settings-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def request(self, source: str, output: str, mode: str, plan: str | None = None) -> dict:
        request = {
            "protocolVersion": 1,
            "requestId": f"settings-{mode}",
            "action": "repair",
            "source": source,
            "expectedSourceSha256": digest(self.workspace / source),
            "output": output,
            "operations": [{
                "name": "bind_document_settings",
                "operationVersion": VERSION,
                "target": {"documentFamily": "text", "scope": "document"},
                "arguments": {},
            }],
            "options": {"validationProfile": "extended-odf", "mode": mode},
        }
        if plan is not None:
            request["expectedPlanSha256"] = plan
        return request

    def test_plan_commit_and_second_run_fence(self) -> None:
        write_document(self.workspace / "source.odt")
        plan = self.host.invoke(self.request("source.odt", "output/fixed.odt", "plan"))
        self.assertEqual(plan.exit_code, 0, plan.response)
        self.assertEqual(plan.response["result"]["operations"][0]["metric"], {
            "name": "missingOrUnreachableWordCompatItems",
            "direction": "decreasing",
            "before": 2,
            "after": 0,
        })
        commit = self.host.invoke(self.request(
            "source.odt", "output/fixed.odt", "commit", plan.response["result"]["planSha256"]
        ))
        self.assertEqual(commit.exit_code, 0, commit.response)
        with zipfile.ZipFile(self.workspace / "output/fixed.odt") as archive:
            settings = archive.read("settings.xml")
        self.assertIn(f'xmlns:ooo="{OOO}"'.encode(), settings)
        root = ET.fromstring(settings)
        item_set = root.find(
            f"{{{OFFICE}}}settings/{{{CONFIG}}}config-item-set[@{{{CONFIG}}}name='ooo:configuration-settings']"
        )
        self.assertIsNotNone(item_set)
        triples = [
            (item.get(f"{{{CONFIG}}}name"), item.get(f"{{{CONFIG}}}type"), item.text)
            for item in item_set.findall(f"{{{CONFIG}}}config-item")
        ]
        self.assertEqual(triples, [
            ("AdjustTableLineHeightsToGridHeight", "boolean", "false"),
            ("AddExternalLeading", "boolean", "false"),
        ])
        self.assertEqual(root.find(f"{{{OFFICE}}}settings/{{{OFFICE}}}script-data").text, "payload")

        second = self.host.invoke(self.request("output/fixed.odt", "output/twice.odt", "plan"))
        self.assertEqual(second.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED")

    def test_missing_settings_is_a_named_repair_refusal(self) -> None:
        write_document(self.workspace / "source.odt", include_settings=False)
        result = self.host.invoke(self.request("source.odt", "output/fixed.odt", "plan"))
        self.assertEqual(result.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED")
        self.assertIn("settings.xml", result.response["error"]["message"])


if __name__ == "__main__":
    unittest.main()
