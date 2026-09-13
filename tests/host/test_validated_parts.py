# SPDX-License-Identifier: MIT OR Apache-2.0
"""The host-observable contract for validationSummary.validatedParts."""

import hashlib
import os
import pathlib
import shutil
import tempfile
import unittest

from odf_rs_lab import RustToolHost, ToolConfig


ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
VALID = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
VERSION_CONFLICT = (
    ROOT
    / "tests/host/data/package-crosschecks/PART-VERSION-CONFLICT.odt"
)


class ValidatedPartsTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-validated-parts-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def validate(self, source: pathlib.Path, request_id: str):
        staged = self.workspace / source.name
        shutil.copyfile(source, staged)
        digest = hashlib.sha256(staged.read_bytes()).hexdigest()
        return self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": request_id,
                "action": "validate",
                "source": staged.name,
                "expectedSourceSha256": digest,
                "options": {"validationProfile": "strict-odf"},
            }
        )

    def test_valid_odt_reports_five_validated_parts_in_lexicographic_order(self) -> None:
        result = self.validate(VALID, "adr0042-validated-parts-nonempty")
        self.assertEqual(result.exit_code, 0, result.response)
        validated = result.response["result"]["validation"]["validatedParts"]
        self.assertEqual(len(validated), 5)
        self.assertTrue(
            all(set(part) == {"part", "schemaAssetId", "schemaValid"} for part in validated)
        )
        parts = [part["part"] for part in validated]
        self.assertEqual(parts, sorted(parts))

    def test_validated_parts_is_empty_array_when_version_cannot_be_determined(self) -> None:
        # This source is an archived package-crosschecks experiment fixture. The
        # test only reads the original file; it is copied into a temporary
        # workspace first, so the tool itself never touches the archived copy.
        # This is the first host test to depend on experiments/: fixtures/ has
        # no equivalent version-conflict file, and copying the identical bytes
        # into fixtures/ would just duplicate them, so referencing the archived
        # source directly is more honest.
        result = self.validate(VERSION_CONFLICT, "adr0042-validated-parts-empty")
        self.assertNotEqual(result.exit_code, 0, result.response)
        validation = result.response["result"]["validation"]
        self.assertIn("validatedParts", validation)
        self.assertEqual(validation["validatedParts"], [])


if __name__ == "__main__":
    unittest.main()
