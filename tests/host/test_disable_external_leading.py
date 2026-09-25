# SPDX-License-Identifier: MIT OR Apache-2.0
"""Host coverage for disable_external_leading_under_word_grid_metrics v1."""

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
NAME = "disable_external_leading_under_word_grid_metrics"
REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())
VERSION = next(
    entry["operationVersion"]
    for entry in REGISTRY["repairOperations"]
    if entry["name"] == NAME and entry.get("production")
)
OFFICE = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
CONFIG = "urn:oasis:names:tc:opendocument:xmlns:config:1.0"
OOO = "http://openoffice.org/2004/office"


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def item(name: str, kind: str, value: str) -> str:
    return f'<config:config-item config:name="{name}" config:type="{kind}">{value}</config:config-item>'


def write_document(path: pathlib.Path, items: str | None) -> None:
    """A text document whose settings.xml is shaped like LibreOffice's: `ooo`
    bound on the root, a view set, then the configuration set holding `items`.
    `None` leaves settings.xml out."""
    content = f'''<?xml version="1.0"?><office:document-content xmlns:office="{OFFICE}" office:version="1.3"><office:body><office:text/></office:body></office:document-content>'''
    styles = f'''<?xml version="1.0"?><office:document-styles xmlns:office="{OFFICE}" office:version="1.3"><office:styles/></office:document-styles>'''
    parts = {"content.xml": content, "styles.xml": styles}
    if items is not None:
        parts["settings.xml"] = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<office:document-settings xmlns:office="{OFFICE}" xmlns:config="{CONFIG}" '
            f'xmlns:ooo="{OOO}" office:version="1.3"><office:settings>'
            f'<config:config-item-set config:name="ooo:view-settings">{item("ViewAreaTop", "long", "0")}</config:config-item-set>'
            f'<config:config-item-set config:name="ooo:configuration-settings">{items}</config:config-item-set>'
            "</office:settings></office:document-settings>"
        )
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


FLAG_ON = item("MsWordCompGridMetrics", "boolean", "true")
LEADING_ON = item("AddExternalLeading", "boolean", "true")
UNRELATED = item("PrinterName", "string", "keep")


class DisableExternalLeadingHostTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build odf-tool before running host tests")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-leading-host-")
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
            "requestId": f"leading-{mode}",
            "action": "repair",
            "source": source,
            "expectedSourceSha256": digest(self.workspace / source),
            "output": output,
            "operations": [{
                "name": NAME,
                "operationVersion": VERSION,
                "target": {"documentFamily": "text", "scope": "document"},
                "arguments": {},
            }],
            "options": {"validationProfile": "extended-odf", "mode": mode},
        }
        if plan is not None:
            request["expectedPlanSha256"] = plan
        return request

    def test_plan_commit_changes_only_the_item_and_a_second_run_terminates(self) -> None:
        write_document(self.workspace / "source.odt", f"{UNRELATED}{FLAG_ON}{LEADING_ON}")
        plan = self.host.invoke(self.request("source.odt", "output/fixed.odt", "plan"))
        self.assertEqual(plan.exit_code, 0, plan.response)
        self.assertEqual(plan.response["result"]["operations"][0]["metric"], {
            "name": "externalLeadingUnderWordGridMetrics",
            "direction": "decreasing",
            "before": 1,
            "after": 0,
        })
        commit = self.host.invoke(self.request(
            "source.odt", "output/fixed.odt", "commit", plan.response["result"]["planSha256"]
        ))
        self.assertEqual(commit.exit_code, 0, commit.response)

        with zipfile.ZipFile(self.workspace / "source.odt") as source, \
                zipfile.ZipFile(self.workspace / "output/fixed.odt") as fixed:
            self.assertEqual(source.namelist(), fixed.namelist())
            for name in source.namelist():
                if name != "settings.xml":
                    self.assertEqual(source.read(name), fixed.read(name), name)
            settings = fixed.read("settings.xml")
        root = ET.fromstring(settings)
        sets = {
            item_set.get(f"{{{CONFIG}}}name"): [
                (entry.get(f"{{{CONFIG}}}name"), entry.get(f"{{{CONFIG}}}type"), entry.text)
                for entry in item_set.findall(f"{{{CONFIG}}}config-item")
            ]
            for item_set in root.findall(f"{{{OFFICE}}}settings/{{{CONFIG}}}config-item-set")
        }
        self.assertEqual(sets, {
            "ooo:view-settings": [("ViewAreaTop", "long", "0")],
            "ooo:configuration-settings": [
                ("PrinterName", "string", "keep"),
                ("MsWordCompGridMetrics", "boolean", "true"),
                ("AddExternalLeading", "boolean", "false"),
            ],
        })

        # Unlike bind_document_settings, a repaired document is not refused by a
        # fence: it has nothing left to repair, which is the ordinary convergence
        # signal.
        second = self.host.invoke(self.request("output/fixed.odt", "output/twice.odt", "plan"))
        self.assertEqual(second.response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED")

    def test_a_document_without_the_flag_has_nothing_to_repair(self) -> None:
        for label, items in (
            ("no flag", f"{UNRELATED}{LEADING_ON}"),
            ("flag off", f'{item("MsWordCompGridMetrics", "boolean", "false")}{LEADING_ON}'),
        ):
            with self.subTest(label):
                write_document(self.workspace / "source.odt", items)
                result = self.host.invoke(self.request("source.odt", "output/fixed.odt", "plan"))
                self.assertEqual(result.response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED")

    def test_an_ambiguous_item_is_refused(self) -> None:
        write_document(self.workspace / "source.odt", f"{FLAG_ON}{LEADING_ON}{LEADING_ON}")
        result = self.host.invoke(self.request("source.odt", "output/fixed.odt", "plan"))
        self.assertEqual(result.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED")
        self.assertNotIn("requires the package part", result.response["error"]["message"])

    def test_missing_settings_is_a_named_repair_refusal(self) -> None:
        write_document(self.workspace / "source.odt", None)
        result = self.host.invoke(self.request("source.odt", "output/fixed.odt", "plan"))
        self.assertEqual(result.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED")
        self.assertIn("settings.xml", result.response["error"]["message"])


if __name__ == "__main__":
    unittest.main()
