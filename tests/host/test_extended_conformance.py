# SPDX-License-Identifier: MIT OR Apache-2.0
"""The consumer-side view of the `extended-odf` profile.

The core tests prove the filtering rule itself is correct. What this file
checks is different: that the verdict, and how much it skipped, **reach the
caller**, in a frozen shape.

`validate` returns `status: error` plus `SOURCE_DOCUMENT_INVALID` for a
non-conformant document (existing, frozen behaviour), so this file reads the
verdict as "success ⇔ valid".
"""
import hashlib
import os
import pathlib
import shutil
import tempfile
import unittest

from odf_rs_host import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
EXTENDED = ROOT / "fixtures/extended-conformance"
STYLE_CORPUS = ROOT / "fixtures/styles/corpus"

LOEXT = "urn:org:documentfoundation:names:experimental:office:xmlns:loext:1.0"


class ExtendedConformanceTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-extended-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def validate(self, source: pathlib.Path, profile: str):
        shutil.copyfile(source, self.workspace / source.name)
        digest = hashlib.sha256((self.workspace / source.name).read_bytes()).hexdigest()
        return self.host.invoke({
            "protocolVersion": 1,
            "requestId": "extended-conformance-host",
            "action": "validate",
            "source": source.name,
            "expectedSourceSha256": digest,
            "options": {"validationProfile": profile},
        })

    def test_foreign_content_fails_strict_but_passes_extended(self) -> None:
        source = EXTENDED / "EXTENDED-FOREIGN.odt"

        strict = self.validate(source, "strict-odf")
        self.assertNotEqual(strict.exit_code, 0, strict.response)
        self.assertEqual(strict.response["error"]["code"], "SOURCE_DOCUMENT_INVALID")

        extended = self.validate(source, "extended-odf")
        self.assertEqual(extended.exit_code, 0, extended.response)
        validation = extended.response["result"]["validation"]
        self.assertTrue(validation["valid"])
        self.assertEqual(validation["profile"], "extended-odf")

        # How much was skipped must be visible, or `valid` would be hiding its cost.
        filtered = validation["filteredForeign"]
        self.assertEqual(filtered["elements"], 1)
        self.assertEqual(filtered["attributes"], 1)
        self.assertEqual(filtered["namespaces"], [LOEXT])

    def test_a_genuine_structural_error_fails_under_both_profiles(self) -> None:
        """A safety net: `extended-odf` is **not** "anything goes".

        Without this test, an implementation that always returned `valid`
        would also pass the previous test.
        """
        source = EXTENDED / "EXTENDED-REAL-ERROR.odt"
        for profile in ("strict-odf", "extended-odf"):
            with self.subTest(profile=profile):
                result = self.validate(source, profile)
                self.assertNotEqual(result.exit_code, 0, result.response)
                self.assertEqual(
                    result.response["error"]["code"], "SOURCE_DOCUMENT_INVALID"
                )

    def test_filtered_foreign_is_present_and_zero_outside_extended(self) -> None:
        """The frozen representation: **always present**, never omitted.

        Omitting it would make "absent" and "filtered zero" indistinguishable
        to a consumer that does not know the profile.
        """
        source = STYLE_CORPUS / "STYLES-ODT-STYLE-CHAIN.odt"
        for profile in ("strict-odf", "extended-odf"):
            with self.subTest(profile=profile):
                result = self.validate(source, profile)
                self.assertEqual(result.exit_code, 0, result.response)
                validation = result.response["result"]["validation"]
                self.assertIn("filteredForeign", validation)
                self.assertEqual(
                    validation["filteredForeign"],
                    {"elements": 0, "attributes": 0, "namespaces": []},
                    "a document with no foreign content should filter zero under both profiles",
                )
                self.assertEqual(validation["profile"], profile)

    def test_extended_and_strict_agree_when_there_is_no_foreign_content(self) -> None:
        """An observable consequence of the filtering design.

        `extended-odf` does **not** re-serialize when it filters nothing, so
        a serialization round trip cannot itself become a source of
        divergence between the two verdicts.
        """
        source = STYLE_CORPUS / "STYLES-ODT-STYLE-CHAIN.odt"
        strict = self.validate(source, "strict-odf").response["result"]["validation"]
        extended = self.validate(source, "extended-odf").response["result"]["validation"]
        for field in ("valid", "schemaValid", "diagnosticCount"):
            self.assertEqual(strict[field], extended[field], field)


if __name__ == "__main__":
    unittest.main()
