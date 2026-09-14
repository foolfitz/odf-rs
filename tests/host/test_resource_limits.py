# SPDX-License-Identifier: MIT OR Apache-2.0
"""Resource-boundary rejections must be able to name which boundary was hit.

`RESOURCE_VALIDATION_LIMIT` is a folded code for `LIMIT_*`/`XML_LIMIT_*`; the
public code stays frozen, and the specific boundary is instead carried by
`diagnostics[].cause` and `part`. Not being able to pinpoint which limit was
hit is exactly the missing information this addresses.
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
BASE_FIXTURE = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ResourceLimitDiagnosticTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-limit-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def stage_ratio_violation(self) -> str:
        """Build a document whose compression ratio far exceeds the 1000:1 limit."""
        target = self.workspace / "ratio.odt"
        shutil.copyfile(BASE_FIXTURE, target)
        with zipfile.ZipFile(target, "a", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("Pictures/huge.emf", b"\0" * (8 * 1024 * 1024))
        return sha256(target)

    def inspect_request(self, source: str, source_sha256: str) -> dict:
        return {
            "protocolVersion": 1,
            "requestId": "limit-inspect",
            "action": "inspect",
            "source": source,
            "expectedSourceSha256": source_sha256,
            "options": {},
        }

    def test_limit_rejection_names_the_specific_boundary_and_part(self) -> None:
        source_sha256 = self.stage_ratio_violation()
        result = self.host.invoke(self.inspect_request("ratio.odt", source_sha256))

        self.assertNotEqual(result.exit_code, 0, result.response)
        self.assertEqual(result.response["status"], "error")
        # The public code stays frozen.
        self.assertEqual(
            result.response["error"]["code"], "RESOURCE_VALIDATION_LIMIT"
        )

        diagnostics = result.response["diagnostics"]
        self.assertTrue(diagnostics, "a folded code must carry a locatable diagnostic")
        diagnostic = diagnostics[0]
        self.assertEqual(diagnostic["code"], "ODF_VALIDATION_RESOURCE_LIMIT")
        self.assertEqual(diagnostic["category"], "resourceLimit")
        self.assertEqual(
            diagnostic["cause"],
            "LIMIT_COMPRESSION_RATIO_EXCEEDED",
            "cause must name which boundary was hit",
        )
        self.assertEqual(diagnostic["part"], "Pictures/huge.emf")

    def test_valid_document_produces_no_extra_diagnostics(self) -> None:
        target = self.workspace / "clean.odt"
        shutil.copyfile(BASE_FIXTURE, target)
        result = self.host.invoke(self.inspect_request("clean.odt", sha256(target)))
        self.assertEqual(result.exit_code, 0, result.response)
        self.assertEqual(result.response["diagnostics"], [])


if __name__ == "__main__":
    unittest.main()
