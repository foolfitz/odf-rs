# SPDX-License-Identifier: MIT OR Apache-2.0
"""Resource/control-class core codes are no longer swallowed by an upper-layer arm.

This file pins the **keys that can be measured end to end with a natural
fixture**. The keys that can only be exercised by calling directly into
`crates/odf-tool/src/protocol/engine.rs` and `crates/odf-core/src/repair.rs`
live there as Rust tests instead — the protocol surface has no producer of a
cancellation, and no injection point for limits (`ResourceLimits::default()`
is hardcoded inside the engine), so those keys **cannot** be exercised end
to end.

Two things that must be said up front:

1. **Fixtures are always generated at run time and must never land in
   `fixtures/`.** `test_validate_verdict_availability.py`'s population is a
   recursive glob over `fixtures/`, and its full-population equivalence
   check requires every one of them to yield a `result`; this file's
   deeply-nested/malformed fixtures return a tool failure, which would
   break that test outright and drift its population count.

2. **Rebuilding a ZIP must preserve each entry's original `ZipInfo`.**
   Rebuilding with `writestr(name, data)` using a plain string name turns a
   **directory** entry like `Configurations2/` into a **file** entry,
   producing the misleading result `ZIP_ENTRY_DIRECTORY_HAS_PAYLOAD`/
   `ODF_MANIFEST_RESOURCE_MISSING` — that is a bug in the fixture, not a
   behaviour of the thing under test. This is a documented pitfall (both
   sides have hit it).

One of the keys here closes out a regression where a package over the entry
limit going through protocol `validate` used to get
`RESOURCE_DEADLINE_EXCEEDED` with `cause` set to
`LIMIT_ENTRY_COUNT_EXCEEDED` — no deadline was actually exceeded.
"""
import copy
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
CORPUS_MIN = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
REPAIR_CONVERGE = ROOT / "fixtures/p7/repair/P7-REPAIR-CONVERGE.odt"

# converge's production version is read from the registry and **not
# hardcoded** — a hardcoded version would, after the next bump, get
# blocked by the protocol's version gate as `PROTOCOL_INVALID_REQUEST`,
# silently preventing any of the resource-code path this file claims to
# test from running at all (this actually happened once).
CONVERGE_VERSION = next(
    entry["operationVersion"]
    for entry in json.loads(
        (ROOT / "schemas/operations/registry.json").read_text()
    )["repairOperations"]
    if entry["name"] == "converge_duplicate_automatic_styles" and entry.get("production")
)

# Fixed boundaries from `limits.rs`; this file only crosses them, never changes them.
MAX_XML_DEPTH = 256
MAX_XML_ATTRIBUTES_PER_ELEMENT = 1024
MAX_ENTRIES = 10_000


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rewrite_part(source: pathlib.Path, target: pathlib.Path, part: str, mutate) -> str:
    """Rebuild a ZIP, preserving each entry's original `ZipInfo`, replacing only
    the bytes of `part`.

    `compress_size` must be reset -- it is the length of the old data, and
    leaving it in place would make the new entry unreadable.
    """
    with zipfile.ZipFile(source) as archive:
        entries = [(copy.copy(info), archive.read(info.filename)) for info in archive.infolist()]
    with zipfile.ZipFile(target, "w") as out:
        for info, data in entries:
            if info.filename == part:
                data = mutate(data)
            info.compress_size = 0
            out.writestr(info, data, compress_type=info.compress_type)
    return sha256(target.read_bytes())


# Inserted elements always have **no prefix**. A prefix (e.g. `text:`)
# would hit `XML_UNBOUND_PREFIX` first -- a code from the XML
# **well-formedness** class, which is correctly kept in the collapse arm,
# so the measurement would not be exercising the boundary intended at all.
# This actually happened the first time this test was run.
def deepen(depth: int, closing: bytes):
    """Insert `depth` levels of nested elements before `closing`, crossing the depth limit."""
    nest = b"<d>" * depth + b"x" + b"</d>" * depth
    return lambda data: data.replace(closing, nest + closing, 1)


def widen(count: int, closing: bytes):
    """Insert a single element with `count` attributes, crossing the per-element attribute-count limit."""
    attributes = b" ".join(f'a{index}="v"'.encode() for index in range(count))
    element = b"<w " + attributes + b"/>"
    return lambda data: data.replace(closing, element + closing, 1)


def malform(closing: bytes):
    """Insert an element that is never closed, making the part not well-formed."""
    return lambda data: data.replace(closing, b"<d>", 1)


class ResourceControlPassthroughTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-passthrough-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        (self.workspace / "output").mkdir()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    # --- Request construction -------------------------------------------------

    def validate_request(self, source: str, source_sha256: str) -> dict:
        return {
            "protocolVersion": 1,
            "requestId": "resource-control-validate",
            "action": "validate",
            "source": source,
            "expectedSourceSha256": source_sha256,
            "options": {"validationProfile": "strict-odf"},
        }

    def repair_request(self, source: str, source_sha256: str) -> dict:
        return {
            "protocolVersion": 1,
            "requestId": "resource-control-repair",
            "action": "repair",
            "source": source,
            "expectedSourceSha256": source_sha256,
            "output": "output/fixed.odt",
            "operations": [
                {
                    "name": "converge_duplicate_automatic_styles",
                    "operationVersion": CONVERGE_VERSION,
                    "target": {
                        "documentFamily": "text",
                        "scope": "document",
                        "styleFamily": "paragraph",
                    },
                    "arguments": {},
                }
            ],
            "options": {"validationProfile": "strict-odf", "mode": "plan"},
        }

    # --- Fixture generation -------------------------------------------------

    def stage_deep_styles(self, name: str = "deep-styles.odt") -> str:
        return rewrite_part(
            REPAIR_CONVERGE,
            self.workspace / name,
            "styles.xml",
            deepen(MAX_XML_DEPTH + 44, b"</office:styles>"),
        )

    def stage_wide_styles(self, name: str = "wide-styles.odt") -> str:
        return rewrite_part(
            REPAIR_CONVERGE,
            self.workspace / name,
            "styles.xml",
            widen(MAX_XML_ATTRIBUTES_PER_ELEMENT + 1, b"</office:styles>"),
        )

    def stage_malformed_styles(self, name: str = "malformed-styles.odt") -> str:
        return rewrite_part(
            REPAIR_CONVERGE,
            self.workspace / name,
            "styles.xml",
            malform(b"</office:styles>"),
        )

    def stage_entry_flood(self, name: str = "flood.odt") -> str:
        target = self.workspace / name
        shutil.copyfile(CORPUS_MIN, target)
        with zipfile.ZipFile(target) as archive:
            existing = len(archive.infolist())
        with zipfile.ZipFile(target, "a", zipfile.ZIP_DEFLATED) as archive:
            for index in range(MAX_ENTRIES + 1 - existing):
                archive.writestr(f"Filler/{index}.bin", b"x")
        return sha256(target.read_bytes())

    def assert_boundary(self, response: dict, cause_prefix: str) -> None:
        """The public code is `RESOURCE_VALIDATION_LIMIT`; the specific boundary is
        carried by `cause`.

        **Deliberately does not assert `diagnostics[].part`**: `xml.rs`'s
        `part_error()` and `enforce_limit()` hardcode
        `.part("content.xml")` for every preflight error, which is a
        **false value** for a violation in `styles.xml`. This is logged as
        a separate follow-up item (affecting the `validate`/`project`/
        `repair` surfaces, with the fix shape still open), with a note on
        why it is not fixed in passing here. **A diagnostic containing a
        false value must not be pinned here.**
        """
        self.assertEqual(response["error"]["code"], "RESOURCE_VALIDATION_LIMIT")
        self.assertEqual(response["error"]["category"], "resource")
        self.assertIs(response["error"]["retryable"], False)
        diagnostics = response["diagnostics"]
        self.assertTrue(diagnostics, "a folded code must carry a locatable diagnostic")
        diagnostic = diagnostics[0]
        self.assertEqual(diagnostic["code"], "ODF_VALIDATION_RESOURCE_LIMIT")
        self.assertEqual(diagnostic["category"], "resourceLimit")
        self.assertTrue(
            diagnostic["cause"].split(":", 1)[0] == cause_prefix,
            f"cause must name which boundary was hit, got {diagnostic['cause']!r}",
        )

    # --- `repair`'s postcondition path -------------------------------

    def test_the_postprojection_depth_limit_returns_a_resource_code_not_precondition_unsupported(self) -> None:
        source_sha256 = self.stage_deep_styles()
        result = self.host.invoke(self.repair_request("deep-styles.odt", source_sha256))

        self.assertEqual(result.exit_code, 4, result.response)
        self.assert_boundary(result.response, "XML_LIMIT_DEPTH")
        self.assertFalse((self.workspace / "output/fixed.odt").exists())

    def test_the_postprojection_attribute_count_limit_likewise_returns_a_resource_code(self) -> None:
        source_sha256 = self.stage_wide_styles()
        result = self.host.invoke(self.repair_request("wide-styles.odt", source_sha256))

        self.assertEqual(result.exit_code, 4, result.response)
        self.assert_boundary(result.response, "XML_LIMIT_ATTRIBUTES")

    # --- An observable contrast for the split in ground truth ------------------------------------

    def test_an_xml_wellformedness_failure_on_the_same_path_is_still_precondition_unsupported(self) -> None:
        """XML **well-formedness** failures stay on the collapse arm — the
        current public code and message are **true** for them.

        Shares the same path as the depth-limit test above, differing only
        in the input shape. This case turns the split in ground truth (the
        limits class is false, the well-formedness class is true) into an
        observable contrast, rather than a claim with no counter-example.
        """
        source_sha256 = self.stage_malformed_styles()
        result = self.host.invoke(
            self.repair_request("malformed-styles.odt", source_sha256)
        )

        self.assertEqual(result.exit_code, 5, result.response)
        self.assertEqual(
            result.response["error"]["code"], "REPAIR_PRECONDITION_UNSUPPORTED"
        )
        self.assertEqual(
            result.response["error"]["message"],
            "The repair cannot build a verification basis from the source",
            "the nested fallback message; **not** the other one",
        )
        self.assertEqual(len(result.response["diagnostics"]), 0)

    # --- The `validate` surface (closing out a regression) -------------------

    def test_validates_entry_count_limit_returns_validation_limit_not_deadline(self) -> None:
        """**Closes out a regression.**

        A change let `validate`'s package-layer failure run all the way
        through `validate_package()`, making this path reachable for the
        first time; and the arm it used to fall into always raised
        `RESOURCE_DEADLINE_EXCEEDED`. No deadline was ever actually
        exceeded — that was the wrong code.
        """
        source_sha256 = self.stage_entry_flood()
        result = self.host.invoke(self.validate_request("flood.odt", source_sha256))

        self.assertEqual(result.exit_code, 4, result.response)
        self.assertNotEqual(
            result.response["error"]["code"],
            "RESOURCE_DEADLINE_EXCEEDED",
            "no deadline was ever exceeded (closing out a past regression)",
        )
        self.assert_boundary(result.response, "LIMIT_ENTRY_COUNT_EXCEEDED")

    def test_validates_xml_depth_limit_likewise_returns_validation_limit(self) -> None:
        source_sha256 = self.stage_deep_styles("deep-validate.odt")
        result = self.host.invoke(self.validate_request("deep-validate.odt", source_sha256))

        self.assertEqual(result.exit_code, 4, result.response)
        self.assert_boundary(result.response, "XML_LIMIT_DEPTH")


if __name__ == "__main__":
    unittest.main()
