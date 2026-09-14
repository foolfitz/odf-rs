# SPDX-License-Identifier: MIT OR Apache-2.0
"""The consumer-side view of the gate for unclassified style references.

The core tests already prove that the rejection happens. What this file
checks is different: whether the **reason for the rejection** actually
reaches the caller. A defect recorded once here was that the core knew the
reason but the protocol swallowed it — the caller got only a public code, and
at the time that code was `SOURCE_DOCUMENT_INVALID`, which says neither "your
source uses something we don't support" nor "the engine is broken". The
core-side assertions could not see that translation happen.

**The carrier later changed.** The public code became
`PROJECTION_SOURCE_UNSUPPORTED` (which by itself distinguishes those two
cases, as opposed to `TOOL_INTERNAL_FAILURE`), the specific reason is now
carried by a static, per-cause message, and `diagnostics[]` is
**deliberately empty** — the reason for attaching a diagnostic no longer
applies now that the new code covers it, and none of the eight frozen
diagnostic categories is actually true here. This file therefore now pins
the new carrier; the **goal is unchanged**.

**A known narrowing**: the machine-readable triple for `cause` (code +
location + part) no longer surfaces. The message is a channel for humans and
models to read, and code must not branch on it. That trade-off and its
fallback path are recorded elsewhere.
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
FIXTURES = ROOT / "fixtures/projection"

UNCLASSIFIED = "PROJECTION-UNCLASSIFIED-REF.odt"
COLUMN_DEFAULT = "PROJECTION-COLUMN-DEFAULT.odt"
STYLED_TABLE = "PROJECTION-STYLED-TABLE.odt"


class UnclassifiedReferenceTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-unclassified-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def project(self, fixture: str) -> object:
        shutil.copyfile(FIXTURES / fixture, self.workspace / fixture)
        digest = hashlib.sha256((self.workspace / fixture).read_bytes()).hexdigest()
        return self.host.invoke({
            "protocolVersion": 1,
            "requestId": "unclassified-reference-host",
            "action": "project",
            "source": fixture,
            "expectedSourceSha256": digest,
            "options": {},
        })

    def test_unclassified_reference_is_rejected_and_the_reason_reaches_the_caller(self) -> None:
        """The rejection reason is carried by the public code and message, not by diagnostics."""
        result = self.project(UNCLASSIFIED)
        self.assertNotEqual(result.exit_code, 0, result.response)
        self.assertEqual(result.response["status"], "error")

        error = result.response["error"]
        self.assertEqual(error["code"], "PROJECTION_SOURCE_UNSUPPORTED")
        # A static, per-cause message — this is what distinguishes this case
        # from the other five projection-rejection reasons.
        self.assertEqual(
            error["message"],
            "The projection cannot classify a style reference in the source",
        )
        # The rest of the envelope's fields are untouched by this change.
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(error["category"], "document")
        self.assertFalse(error["retryable"])
        # Deliberately empty: none of the eight frozen diagnostic categories
        # is true of "the projection does not support this source", so
        # attaching a diagnostic would necessarily make one field lie.
        self.assertEqual(result.response["diagnostics"], [], result.response)

    def test_document_dependent_projection_rejections_are_distinguishable(self) -> None:
        """The property a past defect threatened still holds, under the new carrier.

        That defect was that "your document uses an unimplemented source" and
        "the engine is broken" were indistinguishable. **The public code by
        itself now makes that distinction** (as opposed to
        `TOOL_INTERNAL_FAILURE`), and **two different projection-rejection
        reasons** are distinguished from each other by the message — this
        test pins the latter, because if it broke, these two cases would
        collapse back into the same `SOURCE_DOCUMENT_INVALID`.
        """
        column = self.project(COLUMN_DEFAULT)
        self.assertNotEqual(column.exit_code, 0, column.response)
        self.assertEqual(
            column.response["error"]["code"], "PROJECTION_SOURCE_UNSUPPORTED"
        )
        self.assertEqual(
            column.response["error"]["message"],
            "The projection does not support a table default cell style source",
        )
        self.assertEqual(column.response["diagnostics"], [], column.response)

        # Same public code, different reason ⇒ the messages must differ, or
        # the two cases would be indistinguishable.
        unclassified = self.project(UNCLASSIFIED)
        self.assertEqual(
            unclassified.response["error"]["code"],
            column.response["error"]["code"],
        )
        self.assertNotEqual(
            unclassified.response["error"]["message"],
            column.response["error"]["message"],
        )

    def test_already_classified_documents_are_unaffected_by_the_scan(self) -> None:
        """The scan is fail-closed, not "reject whenever there is any style reference"."""
        result = self.project(STYLED_TABLE)
        self.assertEqual(result.exit_code, 0, result.response)
        self.assertEqual(result.response["result"]["kind"], "project")
        self.assertGreater(result.response["result"]["stats"]["nodeCount"], 0)


if __name__ == "__main__":
    unittest.main()
