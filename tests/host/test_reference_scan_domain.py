# SPDX-License-Identifier: MIT OR Apache-2.0
"""The reference-scan domain widens to "every ZIP entry whose content is well-formed XML."

This file pins the **exact set of changes** from that widening and the
**six other domains it must not affect**.

The load-bearing case: a dangling `draw:image` reference inside a
sub-document (`Object 1/content.xml`), with `xlink:actuate="onLoad"` (which
counts as an **error**), went undetected by the earlier implementation,
letting the whole document verdict as `valid`. **That is not a missing
warning; it is a flipped verdict.**

**Fixtures are always generated at run time**, never checked into
`fixtures/`. **Rebuilding the ZIP preserves each entry's original
`ZipInfo`** (a documented pitfall).
"""
import copy
import hashlib
import os
import pathlib
import tempfile
import time
import unittest
import zipfile

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
BASE = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"
LARGE = ROOT / "fixtures/corpus/CORPUS-LARGE.ods"

XLINK = 'xmlns:xlink="http://www.w3.org/1999/xlink"'
DRAW = 'xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"'
OFFICE = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
TEXT = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"


def sub_document(body: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<office:document-content xmlns:office="{OFFICE}"'
        f' xmlns:text="{TEXT}" {DRAW} {XLINK} office:version="1.3">'
        f"<office:body><office:text>{body}</office:text></office:body>"
        "</office:document-content>"
    ).encode()


def draw_image(href: str, actuate: str = "onLoad") -> str:
    return (
        f'<draw:frame><draw:image xlink:href="{href}" xlink:type="simple"'
        f' xlink:show="embed" xlink:actuate="{actuate}"/></draw:frame>'
    )


def file_entry(path: str, media_type: str) -> str:
    return (
        f'<manifest:file-entry manifest:full-path="{path}"'
        f' manifest:media-type="{media_type}"/>'
    )


def build(target, *, manifest_inject=None, extra=()):
    with zipfile.ZipFile(BASE) as archive:
        entries = [(copy.copy(i), archive.read(i.filename)) for i in archive.infolist()]
    with zipfile.ZipFile(target, "w") as out:
        for info, data in entries:
            if manifest_inject and info.filename == "META-INF/manifest.xml":
                data = data.decode().replace(
                    "</manifest:manifest>", manifest_inject + "</manifest:manifest>", 1
                ).encode()
            info.compress_size = 0
            out.writestr(info, data, compress_type=info.compress_type)
        for name, payload in extra:
            out.writestr(name, payload)
    return hashlib.sha256(pathlib.Path(target).read_bytes()).hexdigest()


class ReferenceScanDomainTests(unittest.TestCase):
    def setUp(self):
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-scandomain-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self):
        self.temporary.cleanup()

    def validate(self, name, digest):
        return self.host.invoke({
            "protocolVersion": 1, "requestId": "adr0059", "action": "validate",
            "source": name, "expectedSourceSha256": digest,
            "options": {"validationProfile": "strict-odf"}})

    def summary(self, result):
        payload = result.response.get("result") or {}
        validation = payload.get("validation") or {}
        return validation.get("valid"), [
            (d["code"], d.get("cause"), d.get("part"), d["severity"])
            for d in result.response.get("diagnostics", [])
        ]

    def subdocument_package(self, name, body):
        return build(
            self.workspace / name,
            manifest_inject=(
                file_entry("Object 1/", "application/vnd.oasis.opendocument.text")
                + file_entry("Object 1/content.xml", "text/xml")
            ),
            extra=(("Object 1/content.xml", sub_document(body)),),
        )

    # --- The change set for the reference-scan domain ---------------------------------

    def test_dangling_onload_reference_inside_a_subdocument_is_detected(self):
        digest = self.subdocument_package("t1.odt", draw_image("Pictures/absent.png"))
        valid, diagnostics = self.summary(self.validate("t1.odt", digest))
        self.assertIn(
            ("ODF_REFERENCE_MISSING", "ODF_PACKAGE_REFERENCE_MISSING",
             "Object 1/content.xml", "error"),
            diagnostics,
            f"a dangling onLoad reference inside a sub-document must be detected: {diagnostics}")
        self.assertIs(valid, False, "a dangling onLoad reference is an error ⇒ the whole document is invalid")

    def test_an_existing_reference_inside_a_subdocument_is_not_a_false_positive(self):
        """**Before the widening, this case passed vacuously** (the sub-document
        was never scanned at all, so of course there were no diagnostics).

        After the widening it has real content, and it simultaneously
        exercises the **resolution base**: the href `Pictures/p.png` is
        written inside `Object 1/content.xml`, and it must be resolved
        relative to **the directory the part lives in** to hit
        `Object 1/Pictures/p.png`. If the base were wrongly resolved
        against the package root, this case would fail.
        """
        digest = build(
            self.workspace / "t2.odt",
            manifest_inject=(
                file_entry("Object 1/", "application/vnd.oasis.opendocument.text")
                + file_entry("Object 1/content.xml", "text/xml")
                + file_entry("Object 1/Pictures/p.png", "image/png")),
            extra=(("Object 1/content.xml", sub_document(draw_image("Pictures/p.png"))),
                   ("Object 1/Pictures/p.png",
                    bytes.fromhex("89504e470d0a1a0a") + b"\0" * 32)))
        valid, diagnostics = self.summary(self.validate("t2.odt", digest))
        self.assertNotIn("ODF_REFERENCE_MISSING", [d[0] for d in diagnostics], diagnostics)
        self.assertIs(valid, True, diagnostics)

    # --- A named fail-open boundary --------------------------------

    def test_a_non_wellformed_extra_entry_is_skipped_with_zero_diagnostics(self):
        """A **named fail-open boundary**, called out explicitly.

        Raising `ODF_XML_MALFORMED` for this would amount to collaterally
        widening a different domain (the well-formedness diagnostic
        surface) — that is a separate domain requiring its own decision.
        Across three populations this path has **zero witnesses** (106 in
        `fixtures/`, 3 in the M0 baseline, 1 newly saved by LibreOffice
        26.2), so the boundary can only be pinned with this synthetic
        fixture.
        """
        # Before the widening this case likewise passed vacuously -- that
        # entry was never read at all.
        digest = build(
            self.workspace / "f1.odt",
            manifest_inject=file_entry("Extra/broken.xml", "text/xml"),
            extra=(("Extra/broken.xml", b'<?xml version="1.0"?><open>'),))
        valid, diagnostics = self.summary(self.validate("f1.odt", digest))
        self.assertNotIn("ODF_XML_MALFORMED", [d[0] for d in diagnostics], diagnostics)
        self.assertIs(valid, True, f"fail-open: skipped without affecting the verdict: {diagnostics}")

    # --- The other domains are **not** collaterally widened ---------------------------

    def test_the_version_domain_is_not_collaterally_widened_manifest_rdf_raises_no_version_diagnostic(self):
        """`manifest.rdf` is confirmed present in 80 of 106 fixtures and in
        documents newly saved by LibreOffice.

        It is well-formed and has no `office:version`, so if the
        version-declaration domain were collaterally widened, every one of
        them would raise `ODF_VERSION_UNSUPPORTED` (an error), flipping
        roughly 89 documents' verdict at once.
        """
        # The base fixture **already contains** `manifest.rdf` (confirmed:
        # one of `CORPUS-ODT-MIN.odt`'s 9 entries). An earlier version of
        # this test added a second one, which triggered
        # `ZIP_ENTRY_EXACT_DUPLICATE` -- that was a bug in the fixture, not
        # a behaviour of the thing under test. Just use the one that's
        # already there.
        digest = build(self.workspace / "s1.odt")
        with zipfile.ZipFile(self.workspace / "s1.odt") as archive:
            self.assertIn("manifest.rdf", archive.namelist(), "the base fixture must contain manifest.rdf")
            self.assertNotIn(b"xlink", archive.read("manifest.rdf"),
                             "this key must prove that it enters the reference-scan domain without raising a diagnostic; if it carried xlink that would be a different matter")
        valid, diagnostics = self.summary(self.validate("s1.odt", digest))
        self.assertNotIn("ODF_VERSION_UNSUPPORTED", [d[0] for d in diagnostics], diagnostics)
        self.assertIs(valid, True, diagnostics)

    def test_the_schema_validation_domain_is_not_collaterally_widened_subdocuments_are_not_schema_validated(self):
        digest = self.subdocument_package(
            "s2.odt", '<text:p xmlns:text="' + TEXT + '">ok</text:p>')
        result = self.validate("s2.odt", digest)
        payload = (result.response.get("result") or {}).get("validation") or {}
        parts = [p["part"] for p in payload.get("validatedParts", [])]
        self.assertNotIn("Object 1/content.xml", parts,
                         f"the schema-validation domain is not widened -- sub-documents must not enter schema validation: {parts}")

    # --- Five named fail-open exclusions -------------

    def test_each_of_the_five_named_exclusions_is_skipped_with_zero_diagnostics(self):
        """The domain's real boundary is "sniff plus preflight acceptance",
        **narrower than well-formed**.

        An independent review round disproved the draft's claim that this
        domain is isomorphic to the general well-formedness rule, using
        five probes that this test reproduces: each of the five classes
        gets one **dangling `onLoad` reference** (verdict-flipping
        severity), and this implementation returns `valid: true` with zero
        diagnostics for every one of them, while the counterpart oracle's
        parser (a reference `ET.fromstring`-based implementation)
        **accepts all five classes**.

        ⇒ These five classes are named fail-open boundaries at the same
        level as the one above, and must be pre-registered as an
        **expected-divergence class** in the differential probe —
        otherwise the differential would miscount this domain difference
        as a verdict difference.
        """
        dangling = draw_image("MISSING.png")
        body = (
            f'<office:document-content xmlns:office="{OFFICE}"'
            f' xmlns:text="{TEXT}" {DRAW} {XLINK} office:version="1.3">'
            f"<office:body><office:text>{dangling}</office:text></office:body>"
            "</office:document-content>"
        )
        cases = {
            "utf16": ('<?xml version="1.0" encoding="UTF-16"?>' + body).encode("utf-16"),
            "leading-space": b" " * 100 + body.encode(),
            "declared-latin1": b'<?xml version="1.0" encoding="ISO-8859-1"?>' + body.encode(),
            "doctype": b'<?xml version="1.0"?><!DOCTYPE office:document-content>'
            + body.encode(),
            "deep": body.replace(
                dangling, "<d>" * 300 + dangling + "</d>" * 300
            ).encode(),
        }
        for label, payload in cases.items():
            with self.subTest(label):
                name = f"m1-{label}.odt"
                digest = build(
                    self.workspace / name,
                    manifest_inject=file_entry("Extra/x.xml", "text/xml"),
                    extra=(("Extra/x.xml", payload),))
                valid, diagnostics = self.summary(self.validate(name, digest))
                self.assertNotIn("ODF_REFERENCE_MISSING",
                                 [d[0] for d in diagnostics], diagnostics)
                self.assertIs(valid, True,
                              f"named exclusion: skipped without affecting the verdict: {diagnostics}")

    # --- A provenance regression key, now exercisable end to end ----

    def test_percent_encoded_directory_prefix_segments_are_not_decoded_end_to_end(self):
        """A provenance key was previously scoped to the unit-test layer,
        **because the scan domain was then frozen**.

        This widening lifts that precondition: `d%x/sub.xml` is now
        scanned. The prefix segment `d%x` is a ZIP filename literal (not
        decoded), while the href segment is decoded once ⇒ the target is
        `d%x/img.png`. Decoding the whole path would make this key fail.
        """
        sub = sub_document(draw_image("img.png"))
        present = build(
            self.workspace / "t4-present.odt",
            manifest_inject=(file_entry("d%x/sub.xml", "text/xml")
                             + file_entry("d%x/img.png", "image/png")),
            extra=(("d%x/sub.xml", sub),
                   ("d%x/img.png", bytes.fromhex("89504e470d0a1a0a") + b"\0" * 32)))
        valid, diagnostics = self.summary(self.validate("t4-present.odt", present))
        self.assertNotIn("ODF_REFERENCE_MISSING", [d[0] for d in diagnostics], diagnostics)
        self.assertIs(valid, True, diagnostics)

        absent = build(
            self.workspace / "t4-absent.odt",
            manifest_inject=file_entry("d%x/sub.xml", "text/xml"),
            extra=(("d%x/sub.xml", sub),))
        valid, diagnostics = self.summary(self.validate("t4-absent.odt", absent))
        self.assertIn(
            ("ODF_REFERENCE_MISSING", "ODF_PACKAGE_REFERENCE_MISSING", "d%x/sub.xml", "error"),
            diagnostics,
            f"`part` must be the entry name, resolved relative to the part's directory: {diagnostics}")

    # --- A performance regression key -----------------------------

    def test_a_ten_thousand_entry_package_does_not_time_out_after_the_widening(self):
        """**A regression key.** An earlier implementation called
        `read_entry()` per entry (rebuilding the whole `ZipArchive`, i.e.
        re-parsing the entire central directory, each time) ⇒ **O(N^2)**,
        which drove this 10,000-entry document through the 60-second
        deadline, turning `valid` into an `ODF_VALIDATION_RESOURCE_LIMIT`
        tool failure.
        """
        target = self.workspace / "large.ods"
        target.write_bytes(LARGE.read_bytes())
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        started = time.monotonic()
        valid, diagnostics = self.summary(self.validate("large.ods", digest))
        elapsed = time.monotonic() - started
        self.assertIs(valid, True, f"took {elapsed:.1f}s, diagnostics={diagnostics}")
        # 20-second threshold: the two regimes this key distinguishes are
        # **0.5 seconds** (the correct implementation) and **>60 seconds**
        # (O(N^2)); 20 has discriminating power anywhere in between, while
        # still tolerating debug builds and machine jitter. `CORPUS-LARGE`
        # sits exactly at the `max_entries` limit (10,000) ⇒ this key
        # defines **the worst-case acceptable entry count**. **Do not
        # loosen it** -- loosening it throws away its discriminating power.
        self.assertLess(elapsed, 20.0, "a 10,000-entry package must not come close to the 60-second deadline")


if __name__ == "__main__":
    unittest.main()
