# SPDX-License-Identifier: MIT OR Apache-2.0
"""Acceptance gate for `delete_unused_automatic_styles`.

Built entirely on **self-produced** fixtures (`fixtures/p7/repair/`), so it
runs to completion without any corpus — real-document corpora are allowed to
be skipped and are explicitly not a regression gate.

`test_list_valued_reference_attributes_protect_a_style_from_deletion` is a
permanent regression case: a second review round found that whole-value
comparison misses `text:class-names` — in practice, 10 of the 723 styles a
naive scan judged unused were actually still referenced.

**The specific reason for a fail-closed rejection now moves through
`error.message` instead of `diagnostics[].cause`**: the collapse arm no
longer attaches a validation diagnostic (`ODF_PACKAGE_INVALID`/`package` is
false for this arm). **The narrowing of the machine-readable channel is an
explicitly accepted loss** — code must not branch on `message`, so what is
lost is **telling the two apart programmatically**, not knowing which one it
is. `test_conditional_styles_and_automatic_chains_are_both_fail_closed`
therefore now asserts the static per-cause messages, while keeping the
load-bearing property that the two reasons' messages must differ.
"""
import hashlib
import json
import os
import pathlib
import shutil
import tempfile
import unittest
import zipfile

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
FIXTURES = ROOT / "fixtures/p7/repair"

NS_OFFICE = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
NS_STYLE = "urn:oasis:names:tc:opendocument:xmlns:style:1.0"

# delete's production version is read from the registry and **not
# hardcoded** — a hardcoded version would, after the next bump, get blocked
# by the protocol's version gate as `PROTOCOL_INVALID_REQUEST`, silently
# turning this file's tests into tests of "an old version gets rejected"
# while none of what they **claim** to test would actually run (the converge
# side carries the same note; this happened on the delete side too, the last
# time its production version was bumped).
DELETE_VERSION = next(
    entry["operationVersion"]
    for entry in json.loads(
        (ROOT / "schemas/operations/registry.json").read_text()
    )["repairOperations"]
    if entry["name"] == "delete_unused_automatic_styles" and entry.get("production")
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def paragraph_automatic_styles(path: pathlib.Path) -> set[str]:
    """An independent oracle: reads directly with ElementTree, sharing no code with Rust + xot."""
    import xml.etree.ElementTree as ET

    with zipfile.ZipFile(path) as archive:
        root = ET.fromstring(archive.read("content.xml"))
    automatic = next(root.iter(f"{{{NS_OFFICE}}}automatic-styles"))
    return {
        child.get(f"{{{NS_STYLE}}}name")
        for child in automatic
        if child.tag == f"{{{NS_STYLE}}}style"
        and child.get(f"{{{NS_STYLE}}}family") == "paragraph"
    }


def unreferenced_oracle(path: pathlib.Path) -> set[str]:
    """A differential oracle: an independent Python implementation of the conservative scan."""
    import xml.etree.ElementTree as ET

    with zipfile.ZipFile(path) as archive:
        root = ET.fromstring(archive.read("content.xml"))
    referenced: set[str] = set()
    for element in root.iter():
        is_style = element.tag == f"{{{NS_STYLE}}}style"
        for attribute, value in element.attrib.items():
            if is_style and attribute == f"{{{NS_STYLE}}}name":
                continue
            referenced.update(value.split())
    return {name for name in paragraph_automatic_styles(path) if name not in referenced}


class DeleteUnusedStylesTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-delete-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage(self, fixture: str) -> str:
        shutil.copyfile(FIXTURES / fixture, self.workspace / "doc.odt")
        return sha256((self.workspace / "doc.odt").read_bytes())

    def request(self, source_sha256: str, mode: str, plan_sha256: str | None = None) -> dict:
        request = {
            "protocolVersion": 1,
            "requestId": f"delete-{mode}",
            "action": "repair",
            "source": "doc.odt",
            "expectedSourceSha256": source_sha256,
            "output": "output/fixed.odt",
            "operations": [
                {
                    "name": "delete_unused_automatic_styles",
                    "operationVersion": DELETE_VERSION,
                    "target": {
                        "documentFamily": "text",
                        "scope": "document",
                        "styleFamily": "paragraph",
                    },
                    "arguments": {},
                }
            ],
            "options": {"validationProfile": "strict-odf", "mode": mode},
        }
        if plan_sha256 is not None:
            request["expectedPlanSha256"] = plan_sha256
        return request

    def plan_then_commit(self, fixture: str):
        source_sha256 = self.stage(fixture)
        plan = self.host.invoke(self.request(source_sha256, "plan"))
        if plan.exit_code != 0:
            return plan, None
        commit = self.host.invoke(
            self.request(source_sha256, "commit", plan.response["result"]["planSha256"])
        )
        return plan, commit

    # ---- Independent oracle differential ----

    def test_metric_agrees_with_the_independent_oracle(self) -> None:
        for fixture in ("P7-REPAIR-ORPHANS.odt", "P7-REPAIR-CLASS-NAMES.odt"):
            with self.subTest(fixture=fixture):
                source_sha256 = self.stage(fixture)
                plan = self.host.invoke(self.request(source_sha256, "plan"))
                self.assertEqual(plan.exit_code, 0, plan.response)
                measured = plan.response["result"]["operations"][0]["metric"]["before"]
                expected = unreferenced_oracle(FIXTURES / fixture)
                self.assertEqual(
                    measured, len(expected), f"Rust metric disagrees with the Python oracle: {sorted(expected)}"
                )

    # ---- Permanent regression case ----

    def test_list_valued_reference_attributes_protect_a_style_from_deletion(self) -> None:
        _, commit = self.plan_then_commit("P7-REPAIR-CLASS-NAMES.odt")
        self.assertEqual(commit.exit_code, 0, commit.response)
        retained = paragraph_automatic_styles(self.workspace / "output/fixed.odt")
        self.assertIn("CLASSREF", retained, "a style referenced via text:class-names must not be deleted")
        self.assertNotIn("ORPHAN0", retained, "a genuinely unreferenced style should be deleted")

    # ---- Happy path and postcondition ----

    def test_deletes_unused_styles_with_zero_computed_style_change(self) -> None:
        source_sha256 = self.stage("P7-REPAIR-ORPHANS.odt")
        before_projection = self.projection(source_sha256)

        plan = self.host.invoke(self.request(source_sha256, "plan"))
        self.assertEqual(plan.response["result"]["operations"][0]["metric"]["before"], 12)
        commit = self.host.invoke(
            self.request(source_sha256, "commit", plan.response["result"]["planSha256"])
        )
        self.assertEqual(commit.exit_code, 0, commit.response)
        self.assertEqual(commit.response["result"]["rewrittenParts"], ["content.xml"])

        retained = paragraph_automatic_styles(self.workspace / "output/fixed.odt")
        self.assertFalse({f"ORPHAN{index}" for index in range(12)} & retained)

        # External re-confirmation: the output projection's nodes are identical to the input's.
        output_sha256 = sha256((self.workspace / "output/fixed.odt").read_bytes())
        shutil.copyfile(self.workspace / "output/fixed.odt", self.workspace / "after.odt")
        after_projection = self.projection(output_sha256, source="after.odt")
        self.assertEqual(before_projection["nodes"], after_projection["nodes"])

    def projection(self, source_sha256: str, source: str = "doc.odt") -> dict:
        result = self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "proj",
                "action": "project",
                "source": source,
                "expectedSourceSha256": source_sha256,
                "options": {},
            }
        )
        self.assertEqual(result.exit_code, 0, result.response)
        return result.response["result"]

    def test_source_is_untouched_and_undeclared_parts_are_preserved_byte_for_byte(self) -> None:
        source_sha256 = self.stage("P7-REPAIR-ORPHANS.odt")
        before = {}
        with zipfile.ZipFile(self.workspace / "doc.odt") as archive:
            for info in archive.infolist():
                before[info.filename] = sha256(archive.read(info.filename))

        plan = self.host.invoke(self.request(source_sha256, "plan"))
        self.host.invoke(
            self.request(source_sha256, "commit", plan.response["result"]["planSha256"])
        )
        self.assertEqual(sha256((self.workspace / "doc.odt").read_bytes()), source_sha256)

        with zipfile.ZipFile(self.workspace / "output/fixed.odt") as archive:
            for info in archive.infolist():
                digest = sha256(archive.read(info.filename))
                if info.filename == "content.xml":
                    self.assertNotEqual(digest, before[info.filename])
                else:
                    self.assertEqual(digest, before.get(info.filename), info.filename)

    # ---- fail closed ----

    def test_conditional_styles_and_automatic_chains_are_both_fail_closed(self) -> None:
        cases = {
            "P7-REPAIR-STYLE-MAP.odt": (
                "The source contains a conditional style map"
                " the repair cannot analyse statically"
            ),
            "P7-REPAIR-AUTO-CHAIN.odt": (
                "The source contains a style whose parent style name"
                " matches an automatic style"
            ),
        }
        messages = set()
        for fixture, message in cases.items():
            with self.subTest(fixture=fixture):
                source_sha256 = self.stage(fixture)
                plan = self.host.invoke(self.request(source_sha256, "plan"))
                # Caught already at the plan stage.
                self.assertEqual(plan.exit_code, 5, plan.response)
                self.assertEqual(
                    plan.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED"
                )
                # The specific reason must be surfaced, not collapsed into one generic sentence.
                self.assertEqual(plan.response["error"]["message"], message)
                # This arm must not attach a spurious diagnostic.
                self.assertEqual(plan.response.get("diagnostics", []), [])
                self.assertFalse((self.workspace / "output/fixed.odt").exists())
                messages.add(plan.response["error"]["message"])
        # Messages for the same code but different reasons must differ.
        self.assertEqual(len(messages), 2, f"messages were not distinguished: {messages}")

    def test_rejects_with_a_termination_signal_when_there_is_nothing_left_to_delete(self) -> None:
        source_sha256 = self.stage("P7-REPAIR-AUTO-CHAIN.odt")
        # That fixture gets blocked by fail-closed first; use the
        # already-repaired output instead to verify idempotence.
        source_sha256 = self.stage("P7-REPAIR-ORPHANS.odt")
        plan = self.host.invoke(self.request(source_sha256, "plan"))
        self.host.invoke(
            self.request(source_sha256, "commit", plan.response["result"]["planSha256"])
        )
        repaired = (self.workspace / "output/fixed.odt").read_bytes()
        (self.workspace / "doc.odt").write_bytes(repaired)
        again = self.host.invoke(self.request(sha256(repaired), "plan"))
        self.assertEqual(again.exit_code, 5, again.response)
        self.assertEqual(again.response["error"]["code"], "REPAIR_METRIC_NOT_IMPROVED")

    # ---- Section membership ----

    def test_operation_appears_in_capabilities_repair_section(self) -> None:
        source_sha256 = self.stage("P7-REPAIR-ORPHANS.odt")
        result = self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "cap",
                "action": "inspect",
                "source": "doc.odt",
                "expectedSourceSha256": source_sha256,
                "options": {},
            }
        )
        capabilities = result.response["result"]["capabilities"]
        repairs = {item["name"] for item in capabilities["repairOperations"]}
        self.assertIn("delete_unused_automatic_styles", repairs)
        production = {item["name"] for item in capabilities["operations"]}
        self.assertFalse(production & repairs)


if __name__ == "__main__":
    unittest.main()
