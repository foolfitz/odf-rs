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
FO = "urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"

# The negative-padding fixture's twelve offending attributes, one per
# `style:graphic-properties` carrier, each side on three of them.
PADDING_SUBJECTS = {
    f"{{{FO}}}padding-{side}" for side in ("top", "bottom", "left", "right")
}
NOTHING_FILTERED = {"elements": 0, "attributes": 0, "namespaces": []}
ONE_ELEMENT_ONE_ATTRIBUTE = {"elements": 1, "attributes": 1, "namespaces": [LOEXT]}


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


    def test_a_negative_length_stays_an_error_under_both_profiles(self) -> None:
        """`extended-odf` filters foreign content; it does not forgive the schema.

        This fixture is the shape a real LibreOffice save produced: the same
        part carries `loext:` content **and** twelve `fo:padding-*` values that
        are negative, while the ODF datatype is a non-negative length.
        Filtering has to remove the first without touching the second.

        `EXTENDED-REAL-ERROR` cannot stand in for this: it is a *structural*
        violation, which survives any attribute-level filtering bug. Only a
        violation carried by an attribute value can catch stripping that is
        widened to attributes the schema itself decides.
        """
        source = EXTENDED / "EXTENDED-NEGATIVE-PADDING.odt"
        for profile in ("strict-odf", "extended-odf"):
            with self.subTest(profile=profile):
                result = self.validate(source, profile)
                self.assertNotEqual(result.exit_code, 0, result.response)
                self.assertEqual(
                    result.response["error"]["code"], "SOURCE_DOCUMENT_INVALID"
                )
                validation = result.response["result"]["validation"]
                self.assertFalse(validation["valid"])
                self.assertFalse(validation["schemaValid"])

        # `strict-odf` sees both kinds: twelve padding errors plus the two
        # pieces of foreign content. Pinning it here keeps the profile that
        # must not change observable next to the one that does.
        strict = self.validate(source, "strict-odf")
        self.assertEqual(len(strict.response["diagnostics"]), 14)
        self.assertEqual(
            strict.response["result"]["validation"]["filteredForeign"],
            NOTHING_FILTERED,
            "strict-odf must not filter anything",
        )

        # Under `extended-odf`, what survives is exactly the twelve datatype
        # errors -- not merely "some error", which an over-broad filter that
        # happened to leave one diagnostic behind would also satisfy.
        extended = self.validate(source, "extended-odf")
        diagnostics = extended.response["diagnostics"]
        self.assertEqual(len(diagnostics), 12)
        self.assertEqual({item["subject"] for item in diagnostics}, PADDING_SUBJECTS)
        self.assertEqual({item["code"] for item in diagnostics}, {"ODF_SCHEMA_INVALID"})
        self.assertEqual(
            extended.response["result"]["validation"]["filteredForeign"],
            ONE_ELEMENT_ONE_ATTRIBUTE,
            "the foreign content was filtered on this very run, so the surviving "
            "errors are not the result of the filter having failed to run",
        )

    def test_correcting_only_the_length_makes_it_valid_under_extended(self) -> None:
        """The other half of the pair: the document becomes valid once fixed.

        The two fixtures differ in one attribute value and nothing else, so the
        verdict flip has exactly one available cause. `strict-odf` still
        rejects the corrected document, because its `loext:` content is
        untouched -- that is what makes this a witness for the filter doing the
        work, rather than for the document having become unremarkable.
        """
        source = EXTENDED / "EXTENDED-NEGATIVE-PADDING-FIXED.odt"

        strict = self.validate(source, "strict-odf")
        self.assertNotEqual(strict.exit_code, 0, strict.response)
        self.assertEqual(strict.response["error"]["code"], "SOURCE_DOCUMENT_INVALID")
        self.assertEqual(len(strict.response["diagnostics"]), 2, "the loext: pair")

        extended = self.validate(source, "extended-odf")
        self.assertEqual(extended.exit_code, 0, extended.response)
        validation = extended.response["result"]["validation"]
        self.assertTrue(validation["valid"])
        self.assertTrue(validation["schemaValid"])
        self.assertEqual(validation["diagnosticCount"], 0)
        self.assertEqual(
            validation["filteredForeign"],
            ONE_ELEMENT_ONE_ATTRIBUTE,
            "the same foreign content as its negative-padding twin",
        )


if __name__ == "__main__":
    unittest.main()
