# SPDX-License-Identifier: MIT OR Apache-2.0
"""Path semantics for in-package references — four sub-topics in one batch.

This file pins the keys that are **exercisable end to end**. Segment
provenance and decode ordering are **not** exercisable at the protocol level
— the scan domain used to be frozen to the five `STANDARD_PARTS` parts, so a
directory name containing `%` was never scanned. Those two keys are instead
covered by direct-call Rust unit tests in
`crates/odf-core/src/validation.rs`, which explicitly record that they only
prove resolution is correct **if** that state occurs, not that the state
occurs.

**Fixtures are always generated at run time**, never checked into
`fixtures/`: that directory is the population for
`test_validate_verdict_availability.py` and a separate differential probe.

**Rebuilding a ZIP must preserve each entry's original `ZipInfo`**:
rebuilding with `writestr(name, data)` using a plain string name turns a
directory entry into a file entry, producing misleading results (a
documented pitfall).
"""
import copy
import hashlib
import os
import pathlib
import tempfile
import unittest
import zipfile

from odf_rs_lab import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
BASE = ROOT / "fixtures/corpus/CORPUS-ODT-MIN.odt"

XLINK = 'xmlns:xlink="http://www.w3.org/1999/xlink"'
DRAW = 'xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"'
MANIFEST_NS = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"

SUB_CONTENT = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n'
    b'<office:document-content'
    b' xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"'
    b' office:version="1.3"><office:body><office:text/></office:body>'
    b"</office:document-content>"
)
PNG = bytes.fromhex("89504e470d0a1a0a") + b"\0" * 32


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def draw_object(href: str) -> str:
    return (
        f'<draw:frame {DRAW}><draw:object {XLINK} xlink:href="{href}"'
        ' xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/>'
        "</draw:frame>"
    )


def draw_image(href: str) -> str:
    return (
        f'<draw:frame {DRAW}><draw:image {XLINK} xlink:href="{href}"'
        ' xlink:type="simple" xlink:show="embed" xlink:actuate="onLoad"/>'
        "</draw:frame>"
    )


def build(
    target: pathlib.Path,
    *,
    content_inject: str | None = None,
    manifest_inject: str | None = None,
    extra_entries: tuple[tuple[str, bytes], ...] = (),
) -> str:
    with zipfile.ZipFile(BASE) as archive:
        entries = [
            (copy.copy(info), archive.read(info.filename)) for info in archive.infolist()
        ]
    with zipfile.ZipFile(target, "w") as out:
        for info, data in entries:
            if content_inject and info.filename == "content.xml":
                data = data.decode().replace(
                    "</office:text>", content_inject + "</office:text>", 1
                ).encode()
            if manifest_inject and info.filename == "META-INF/manifest.xml":
                data = data.decode().replace(
                    "</manifest:manifest>", manifest_inject + "</manifest:manifest>", 1
                ).encode()
            info.compress_size = 0
            out.writestr(info, data, compress_type=info.compress_type)
        for name, payload in extra_entries:
            out.writestr(name, payload)
    return sha256(target.read_bytes())


def file_entry(path: str, media_type: str) -> str:
    return (
        f'<manifest:file-entry manifest:full-path="{path}"'
        f' manifest:media-type="{media_type}"/>'
    )


class ReferencePathSemanticsTests(unittest.TestCase):
    def setUp(self) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            self.fail("build the odf-tool binary first")
        self.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-refpath-host-")
        self.workspace = pathlib.Path(self.temporary.name).resolve()
        self.host = RustToolHost(
            ToolConfig.create(BINARY.resolve(), self.workspace, ROOT.resolve())
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def validate(self, name: str, digest: str) -> dict:
        return self.host.invoke(
            {
                "protocolVersion": 1,
                "requestId": "adr0058",
                "action": "validate",
                "source": name,
                "expectedSourceSha256": digest,
                "options": {"validationProfile": "strict-odf"},
            }
        )

    def summary(self, result) -> tuple[bool | None, list[tuple[str, str | None]]]:
        payload = result.response.get("result") or {}
        validation = payload.get("validation") or {}
        diagnostics = [
            (item["code"], item.get("cause")) for item in result.response.get("diagnostics", [])
        ]
        return validation.get("valid"), diagnostics

    def assert_no_reference_diagnostic(self, result, *, require_valid: bool = True) -> None:
        """**`require_valid` must not be omitted.**

        Asserting only "there is no reference diagnostic" passes
        **vacuously** if the whole package was already rejected at an
        earlier manifest gate (for example, `PERCENT_ENCODING_INVALID` for
        a literal `%` declaration, before this file's fix). In that case
        the reference check never ran at all, so the assertion holds
        trivially. One reverse-control case passed exactly this way before
        the fix.
        """
        valid, diagnostics = self.summary(result)
        if require_valid:
            self.assertIs(valid, True, f"diagnostics={diagnostics}")
        offending = [
            item
            for item in diagnostics
            if item[0] in {"ODF_REFERENCE_MISSING", "ODF_EXTERNAL_REFERENCE"}
            or item[1]
            in {"ODF_REFERENCE_PATH_INVALID", "ODF_PACKAGE_REFERENCE_MISSING"}
        ]
        self.assertEqual(offending, [], f"valid={valid} diagnostics={diagnostics}")

    def assert_reference_diagnostic(self, result, code: str, cause: str | None = None) -> None:
        """`ODF_REFERENCE_PATH_INVALID` is a **cause**; the public code is
        `ODF_PACKAGE_INVALID`.

        An earlier version asserted the cause as if it were the code, and
        three cases went red — noted here so it doesn't happen again.
        """
        _, diagnostics = self.summary(result)
        if cause is None:
            self.assertIn(code, [item[0] for item in diagnostics], diagnostics)
        else:
            self.assertIn((code, cause), diagnostics, diagnostics)

    # --- Directory targets ----------------------------------

    def test_a_reference_to_an_in_package_directory_is_no_longer_dangling(self) -> None:
        """ODF Packages §3.7 step 12: "a file **or directory** name within the package".

        `./Object 1` is LibreOffice's standard serialization form for an
        embedded object; the M0 baseline corpus's
        `calc-department-budget/artifact.ots` writes it verbatim.
        """
        digest = build(
            self.workspace / "dir.odt",
            content_inject=draw_object("./Object 1"),
            manifest_inject=(
                file_entry("Object 1/", "application/vnd.oasis.opendocument.text")
                + file_entry("Object 1/content.xml", "text/xml")
            ),
            extra_entries=(("Object 1/content.xml", SUB_CONTENT),),
        )
        self.assert_no_reference_diagnostic(self.validate("dir.odt", digest))

    def test_a_file_with_a_shared_prefix_must_not_make_a_directory_appear_to_exist(self) -> None:
        """A pin for a negative case: matching must compare against
        `<target>/`, not `<target>`.

        `Object 1x/a.png` exists, but the directory `Object 1` does not.
        """
        digest = build(
            self.workspace / "pathological.odt",
            content_inject=draw_object("./Object 1"),
            manifest_inject=file_entry("Object 1x/a.png", "image/png"),
            extra_entries=(("Object 1x/a.png", PNG),),
        )
        self.assert_reference_diagnostic(
            self.validate("pathological.odt", digest), "ODF_REFERENCE_MISSING"
        )

    # --- The manifest side is no longer decoded ----------------------------

    def test_a_literal_percent_sign_in_the_manifest_is_no_longer_rejected(self) -> None:
        """`Pictures/100%.png` is a legal ZIP filename.

        The ZIP specification that all three ODF versions quote verbatim
        contains zero `%`/escape rules; it defines `full-path` as the ZIP
        central directory's filename notation, typed as `string`.
        """
        digest = build(
            self.workspace / "pct-manifest.odt",
            manifest_inject=file_entry("Pictures/100%.png", "image/png"),
            extra_entries=(("Pictures/100%.png", PNG),),
        )
        valid, diagnostics = self.summary(self.validate("pct-manifest.odt", digest))
        self.assertNotIn(
            "ODF_PACKAGE_INVALID",
            [item[0] for item in diagnostics],
            f"a legal literal % filename must not be rejected: {diagnostics}",
        )
        self.assertIs(valid, True, diagnostics)

    # --- Decoding on the reference side --------------------------

    def test_a_percent_encoded_href_decodes_to_hit_the_literal_entry(self) -> None:
        digest = build(
            self.workspace / "pct-href.odt",
            content_inject=draw_image("Pictures/a%20b.png"),
            manifest_inject=file_entry("Pictures/a b.png", "image/png"),
            extra_entries=(("Pictures/a b.png", PNG),),
        )
        self.assert_no_reference_diagnostic(self.validate("pct-href.odt", digest))

    def test_percent_two_five_decodes_to_a_literal_percent_sign(self) -> None:
        digest = build(
            self.workspace / "pct25.odt",
            content_inject=draw_image("Pictures/a%25b.png"),
            manifest_inject=file_entry("Pictures/a%b.png", "image/png"),
            extra_entries=(("Pictures/a%b.png", PNG),),
        )
        self.assert_no_reference_diagnostic(self.validate("pct25.odt", digest))

    def test_accepted_edge_a_literal_percent_sign_in_the_href_is_path_invalid(self) -> None:
        """An accepted edge case: **valid -> invalid**, not dangling.

        In `%.p`, `.` is not a hex digit ⇒ it does not match
        `pct-encoded = "%" HEXDIG HEXDIG` ⇒ it is not a legal IRI. RFC 3987
        §3.1 states `%` **MUST NOT** be leniently pre-processed (contrast:
        whitespace **MAY** be). Per spec, this href should have been
        written as `%25` all along.
        """
        digest = build(
            self.workspace / "literal-pct-href.odt",
            content_inject=draw_image("Pictures/100%.png"),
            manifest_inject=file_entry("Pictures/100%.png", "image/png"),
            extra_entries=(("Pictures/100%.png", PNG),),
        )
        self.assert_reference_diagnostic(
            self.validate("literal-pct-href.odt", digest),
            "ODF_PACKAGE_INVALID",
            "ODF_REFERENCE_PATH_INVALID",
        )

    # --- `.` in a non-root part (a behaviour flip) ---------------------

    def test_a_dot_in_a_non_root_part_is_no_longer_dangling(self) -> None:
        """A review round used a probe to find a behaviour flip the draft had missed.

        The earlier `resolve_package_reference()` returned zero
        diagnostics for `.` only in the **root** part; for a subdirectory
        part like `META-INF/manifest.xml` it returned
        `Ok(Some("META-INF"))`, which fell into the dangling check ⇒ an
        error.
        """
        digest = build(
            self.workspace / "dot-manifest.odt",
            manifest_inject=f'<manifest:encrypted-key xmlns:xlink="http://www.w3.org/1999/xlink" xlink:href="."/>',
        )
        result = self.validate("dot-manifest.odt", digest)
        _, diagnostics = self.summary(result)
        self.assertNotIn(
            "ODF_REFERENCE_MISSING",
            [item[0] for item in diagnostics],
            f"`.` resolves to the part's own directory, which necessarily exists: {diagnostics}",
        )

    # --- What stays unchanged ----------------------------------------

    def test_all_four_zero_diagnostic_shapes_stay_zero_diagnostic(self) -> None:
        for label, href, valid in [
            ("fragment", "#Frame1", True),
            # `?x` fails RelaxNG's `anyIRI` -- that is a **schema-layer**
            # fact, unrelated to reference semantics. The reference check
            # finishes running before the schema check, so this case
            # **does not pass vacuously**: the assertion below separately
            # confirms every remaining diagnostic is a schema-class one.
            ("query", "?x", False),
            ("dot-root", ".", True),
            ("to-root", "Pictures/..", True),
        ]:
            with self.subTest(label):
                name = f"s1-{label}.odt"
                digest = build(self.workspace / name, content_inject=draw_image(href))
                result = self.validate(name, digest)
                self.assert_no_reference_diagnostic(result, require_valid=valid)
                if not valid:
                    _, diagnostics = self.summary(result)
                    self.assertTrue(diagnostics, "there must be a diagnostic, or this case is meaningless")
                    self.assertEqual(
                        {item[0] for item in diagnostics},
                        {"ODF_SCHEMA_INVALID"},
                        f"only a schema-layer failure is allowed, proving the pipeline passed through the reference stage: {diagnostics}",
                    )

    def test_absolute_paths_and_colons_remain_errors(self) -> None:
        """A deliberate, pre-existing deviation from the spec that this change does not touch."""
        for label, href in [("absolute", "/a.png"), ("colon", "./a:b")]:
            with self.subTest(label):
                name = f"s2-{label}.odt"
                digest = build(self.workspace / name, content_inject=draw_image(href))
                self.assert_reference_diagnostic(
                    self.validate(name, digest),
                    "ODF_PACKAGE_INVALID",
                    "ODF_REFERENCE_PATH_INVALID",
                )


if __name__ == "__main__":
    unittest.main()
