# SPDX-License-Identifier: MIT OR Apache-2.0
"""Host tests for the `renamed` field in `repair`'s **commit** response.

The faithfulness criterion and the existence criterion share the same
batch of witnesses, so they live in the same file.

**The population is the Cartesian product of (production repair
operations x their declared styleFamily)**, parsed from
`schemas/operations/registry.json` — not a hand-copied list of operation
names, nor one hand-picked sample per operation. If the registry gains a
family (or a production operation) and the witness table does not keep
up, `test_the_witness_table_key_set_equals_the_registrys_declared_cartesian_product`
turns red: the witness table must never be narrower than the population.

**The instrument for faithfulness is an artifact, not the tool's own
report**: `derive_pairs.py` independently derives the declaration
sequence from the input and output `styles.xml`, sharing no code with
`odf-core`; its file hash is pinned here, so any change to it turns this
test red.

**The instrument's precondition is checkable, not assumed**:
`derive_pairs.py`'s `order` counts `office:styles`'s **element**
children, while `declaration_site_key()` in
`crates/odf-core/src/repair.rs` counts **every** child node in the
underlying XML tree. The two agree only when `office:styles` contains no
character data. `oracle_domain()` checks this precondition for each
witness and **fails explicitly** when it does not hold — an instrument
reporting the object wrong where it is itself undefined would be
measuring the instrument, not the object.

**Why the host is the enforcer, not the tool**: the `required` keyword by
itself makes nothing turn red — the tool does not validate its own
response. What actually turns red is the reference host
(`odf_rs_host/protocol.py` validates every response against
`response.schema.json`, raising `HOST_RESPONSE_SCHEMA_INVALID` on a
mismatch). So every successful return from `invoke()` in this file
already exercises response-schema validation.

The witness has two scale requirements, asserted by
`test_the_witness_sequence_has_ordering_discriminating_power_and_scale`
itself, not left to a comment:

1. The rename-witness sequence's length is >= `WITNESS_MIN_PAIRS` — the
   shorter the sequence, the more transformations act as the identity on
   it.
2. That sequence is **neither** ascending **nor** descending on any
   single field; the set of fields comes from `response.schema.json`'s
   `renamed.items.required`, not three hand-copied names. Without this,
   `sort_by(old_name)`/`sort_by(new_name)`/`sort_by(site)` would each act
   as the identity on the witness, and a criterion checking "the sequence
   is unchanged" would pass vacuously against every one of them.

`rename_converted_named_styles` and `delete_unused_converted_named_styles`
act on named declarations in `styles.xml`, while the fixture generator
tool only replaces `content.xml` — so `fixtures/repair/` has no
fixture for them. This file reuses that generator's **method** (copy from
a pinned base, replace only the part under change, carry every other
entry and its ZIP metadata over with `copy.copy(ZipInfo)`) to generate
fixtures **at run time**, never checked into `fixtures/` — the same
convention as `test_reference_scan_domain.py`.
"""
import copy
import hashlib
import importlib.util
import itertools
import json
import os
import pathlib
import shutil
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

from odf_rs_host import RustToolHost, ToolConfig

ROOT = pathlib.Path(__file__).resolve().parents[2]
BINARY = pathlib.Path(os.environ.get("ODF_RS_TOOL_BINARY", ROOT / "target/debug/odf-tool"))
FIXTURES = ROOT / "fixtures/repair"
BASE = ROOT / "fixtures/styles/corpus/STYLES-ODT-STYLE-CHAIN.odt"

REGISTRY = json.loads((ROOT / "schemas/operations/registry.json").read_text())
RESPONSE_SCHEMA = json.loads(
    (ROOT / "schemas/protocol/v1/response.schema.json").read_text()
)
# The field set of a `renamed` element -- **taken from the schema**.
# `additionalProperties: false` plus three required fields make this set
# closed; hand-copying it would turn a closed set into a mirror.
PAIR_KEYS = tuple(
    RESPONSE_SCHEMA["$defs"]["repairCommitOperationStatus"]["properties"]["renamed"][
        "items"
    ]["required"]
)

OFFICE = "{urn:oasis:names:tc:opendocument:xmlns:office:1.0}"
STYLE = "{urn:oasis:names:tc:opendocument:xmlns:style:1.0}"

# The instrument for faithfulness, referenced read-only: pinned by hash, so
# any change to the instrument itself turns this test red.
DERIVE_PAIRS = (
    ROOT
    / "tests/host/support/derive_pairs.py"
)
DERIVE_PAIRS_SHA256 = "896864cf54f75a689c36a843085e33f2d7f08876056d3b42190dd41c49afafca"

# Witness scale and composition. 99 referenced converted-fingerprint named
# styles ⇒ 99 rename pairs, declaration indices 10-111 (three unreferenced
# orphan styles occupy 107-109).
# Three separate facts each carry weight:
#   * 99 > 64: a silent-upper-bound transformation such as `truncate(64)`
#     is not the identity on this witness. **Its limit is recorded
#     explicitly**: `truncate(k)` for k >= 99 would still be the identity
#     on this particular witness -- a known residual.
#   * The index crosses 100: the `site` string's lexicographic order
#     therefore differs from document order (`|100|` sorts before `|11|`),
#     so `sort_by(site)` is not the identity. If every index were two
#     digits, lexicographic order would equal document order and that
#     transformation would pass vacuously.
#   * **Three old-name shapes and two new-name arms appear together in the
#     same witness.** An earlier draft's witness had only `WW8Num*` and the
#     fallback arm, so a filter such as
#     `.filter(|s| s.old_name.starts_with("WW8Num"))` would pass every
#     criterion at the serialization boundary -- it would be the identity
#     on that witness. Which names belong to which branch is defined in
#     `crates/odf-core/src/repair.rs` (see the `OLD_NAME_SHAPES`/
#     `NEW_NAME_ARMS` docstrings below); the **correspondence** between
#     that and the two populations in `repair.rs` is a mirror and is
#     logged as a known residual.
WITNESS_WW_UNDERSCORE = 48
WITNESS_WW8NUM = 48
WITNESS_UNREFERENCED = 3
WITNESS_MIN_PAIRS = 65

# The old-name shapes and new-name arms this witness constructs.
# **Membership lives in this file** (this file generates the witness), so
# these two tables are closed with respect to "does the witness cover the
# shapes it constructs itself"; what is a mirror is the **correspondence**
# between these tables and the two code populations in `repair.rs` -- that
# is a measurement, not a hard condition, and is logged as a known
# residual.
#   Old names: `matches_converted_fingerprint()` (`crates/odf-core/src/repair.rs:491-495`)
#   New names: `assign_renamed_names()` (same file, `:2983-3013`)
OLD_NAME_SHAPES = {
    "WW_": lambda name: name.startswith("WW_"),
    "WW8Num": lambda name: name.startswith("WW8Num"),
    "List_20_Paragraph": lambda name: name == "List_20_Paragraph",
}
NEW_NAME_ARMS = {
    "fallback": lambda name: name.startswith("ConvertedStyle"),
    "readable": lambda name: not name.startswith("ConvertedStyle"),
}

REQUEST_SCHEMA = json.loads(
    (ROOT / "schemas/protocol/v1/request.schema.json").read_text()
)


def request_option_axes(options: dict | None = None) -> dict[str, list]:
    """Every request-shape axis of `repairCommitOptions`, parsed from the request schema.

    **Parsed from the request schema, not hand-copied.** An earlier
    witness hardcoded `validationProfile` to `strict-odf`, so an engine
    change that emitted an empty sequence for anything other than
    `strict-odf` would have passed every criterion.

    **An axis is defined by "how many sendable shapes does the value space
    have", not "which schema keyword is used"**:

    * An `enum` field -- one shape per member; a non-required one also
      includes `None` (absence is itself a shape).
    * **A required `const`** -- exactly one shape, always emitted (`mode`
      is filled in by the harness), so it is not an axis.
    * **A non-required `const`** -- "present/absent" is **two** shapes, so
      it **is** a two-valued axis.

    The last point is a fix. The original implementation always skipped
    `const` with `continue`, silently dropping non-required `const`
    properties out of the coverage population: an end-to-end mutation
    confirmed that after adding a non-required `const` option, plus an
    engine change that cleared `renamed` whenever that option was present,
    every existing check stayed green while the artifact actually changed
    99 declarations and the response reported 0.
    """
    if options is None:
        options = REQUEST_SCHEMA["$defs"]["repairCommitOptions"]
    required = set(options.get("required", ()))
    axes: dict[str, list] = {}
    for field, schema in options["properties"].items():
        if "const" in schema:
            if field in required:
                continue
            axes[field] = [schema["const"], None]
            continue
        assert "enum" in schema, (
            f"repairCommitOptions.{field} is neither an enum axis nor a non-required const -- "
            "request_option_axes()'s classification must cover every member of properties"
        )
        values = list(schema["enum"])
        if field not in required:
            values.append(None)
        axes[field] = values
    assert axes, "the request schema's repairCommitOptions has no enum axis at all -- something parsed wrong"
    return axes


REQUEST_AXES = request_option_axes()
AXIS_PRODUCT = [
    dict(zip(REQUEST_AXES, combination))
    for combination in itertools.product(*REQUEST_AXES.values())
]

STYLES_CLOSE = "</office:styles>"
TEXT_CLOSE = "</office:text>"
AUTO_CLOSE = "</office:automatic-styles>"


def production_repair_operations() -> dict[str, int]:
    """Parse the `production: true` repair operations from the registry -- **must not be hand-copied**.

    A hardcoded version would not turn red on the next bump: it would
    instead get blocked by the protocol's version gate as
    `PROTOCOL_INVALID_REQUEST`, silently turning this into a test of "an
    old version gets rejected" while none of what it claims to test would
    actually run (this happened once, taking down 9 host tests at the
    same time).
    """
    found: dict[str, int] = {}
    for entry in REGISTRY["repairOperations"]:
        if not entry.get("production"):
            continue
        name = entry["name"]
        assert name not in found, f"{name} has more than one production version"
        found[name] = entry["operationVersion"]
    return found


def registry_domain() -> list[tuple[str, str | None]]:
    """The population: (production repair operations x the registry's declared styleFamily).

    An absent `styleFamily` is represented by `None`, meaning a single
    target shape. A surviving mutation was found precisely on this axis:
    when only `paragraph` was tested, the same operation's `text` instance
    went unwatched.
    """
    out: list[tuple[str, str | None]] = []
    for entry in REGISTRY["repairOperations"]:
        if not entry.get("production"):
            continue
        for family in entry.get("styleFamily") or [None]:
            out.append((entry["name"], family))
    return sorted(out, key=lambda case: (case[0], case[1] or ""))


PRODUCTION = production_repair_operations()
DOMAIN = registry_domain()


def load_derive_pairs():
    actual = hashlib.sha256(DERIVE_PAIRS.read_bytes()).hexdigest()
    assert actual == DERIVE_PAIRS_SHA256, (
        f"derive_pairs.py's hash changed ({actual}) -- the instrument for "
        "faithfulness is pinned by hash and must not be modified"
    )
    spec = importlib.util.spec_from_file_location("derive_pairs_module", DERIVE_PAIRS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def site_key(entry: dict) -> str:
    """The conversion layer under test: `derive_pairs.py`'s output -> a `site` string.

    `site` is produced by `declaration_site_key()` in
    `crates/odf-core/src/repair.rs`, shaped as
    `part|{namespace}local|family|index`; `derive_pairs.py`'s `qname` is
    already `{namespace}local` (`ElementTree`'s tag form), and `order` is
    the document order of the same `office:styles`'s **element** children.
    On both sides, an absent `family` is an empty string.
    """
    return "styles.xml|{qname}|{family}|{order}".format(
        qname=entry["qname"], family=entry["family"] or "", order=entry["order"]
    )


def styles_holder_has_character_data(path: pathlib.Path) -> bool:
    """Whether `office:styles` contains character data -- the checkable form of the instrument's precondition.

    If it does, `derive_pairs.py`'s element order and the engine's
    full-child-node order are no longer equal, and the two cannot be
    compared. **Its blind spot is recorded explicitly**: `ElementTree`
    discards comments and processing instructions by default, so any
    offset those two node kinds would cause is invisible to this
    function -- a known residual.
    """
    with zipfile.ZipFile(path) as archive:
        root = ET.fromstring(archive.read("styles.xml"))
    holder = root.find(OFFICE + "styles")
    if holder is None:
        return False
    if holder.text:
        return True
    return any(child.tail for child in holder)


def _repack(source: zipfile.ZipFile, dest: pathlib.Path, replaced: dict) -> None:
    with zipfile.ZipFile(dest, "w") as out:
        for info in source.infolist():
            payload = replaced.get(info.filename)
            payload = payload.encode() if payload is not None else source.read(info.filename)
            out.writestr(copy.copy(info), payload)


def converted_declarations() -> tuple[list[tuple[str, str | None]], list[str]]:
    """The witness's declaration table: (name, display-name or None), and which of them are referenced.

    Three old-name shapes and two new-name arms appear together: a
    declaration with a `style:display-name` that sanitizes to a legal
    generated name takes the **readable** arm, everything else takes the
    `ConvertedStyle<n>` **fallback** arm. `List_20_Paragraph` is an
    exact-match branch, so there can only be one.
    """
    declared: list[tuple[str, str | None]] = []
    referenced: list[str] = []
    for index in range(1, WITNESS_WW_UNDERSCORE + 1):
        name = f"WW_A{index}"
        declared.append((name, f"Readable WW {index}" if index % 2 == 0 else None))
        referenced.append(name)
    for index in range(1, WITNESS_WW8NUM + 1):
        name = f"WW8Num{index}"
        declared.append((name, f"Readable Num {index}" if index % 3 == 0 else None))
        referenced.append(name)
    declared.append(("List_20_Paragraph", "List Paragraph"))
    referenced.append("List_20_Paragraph")
    for index in range(1, WITNESS_UNREFERENCED + 1):
        declared.append((f"WW8NumOrphan{index}", None))
    return declared, referenced


def build_converted_fixture(dest: pathlib.Path) -> None:
    """Generate at run time an ODT with converted-fingerprint named styles -- the same method as the fixture generator tool.

    Names referenced by content.xml ⇒ rename targets; unreferenced
    `WW8NumOrphan*` names ⇒ deletion targets (the
    `delete_unused_converted_named_styles` case reuses this same
    witness).
    """
    declared, referenced = converted_declarations()
    declarations = "".join(
        f'<style:style style:name="{name}" style:family="paragraph"'
        f' style:parent-style-name="Standard"'
        + (f' style:display-name="{display}"' if display else "")
        + "/>"
        for name, display in declared
    )
    declarations += (
        '<style:style style:name="WW_TEXT1" style:family="text"/>'
        '<text:list-style '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" '
        'style:name="WW8NumList1">'
        '<text:list-level-style-bullet text:level="1" text:bullet-char="•"/>'
        '</text:list-style>'
    )
    body = "".join(
        f'<text:p text:style-name="{name}">converted reference</text:p>'
        for name in referenced
    )
    body += (
        '<text:p><text:span text:style-name="WW_TEXT1">'
        'converted text-family reference</text:span></text:p>'
        '<text:list text:style-name="WW8NumList1">'
        '<text:list-item><text:p>converted list-style reference</text:p></text:list-item>'
        '</text:list>'
    )
    with zipfile.ZipFile(BASE) as source:
        styles = source.read("styles.xml").decode()
        content = source.read("content.xml").decode()
        assert styles.count(STYLES_CLOSE) == 1
        assert content.count(TEXT_CLOSE) == 1
        styles = styles.replace(STYLES_CLOSE, declarations + STYLES_CLOSE, 1)
        content = content.replace(TEXT_CLOSE, body + TEXT_CLOSE, 1)
        _repack(source, dest, {"styles.xml": styles, "content.xml": content})


def build_text_converge_fixture(dest: pathlib.Path) -> None:
    """A duplicate automatic-style group in the `text` family -- a shape the fixture generator tool has no case for.

    Three byte-identical `text`-family automatic styles, each with a user
    ⇒ the two references not pointing at the canonical one can be
    converged. The registry declares that
    `converge_duplicate_automatic_styles` supports `text`, so the
    population has this cell, and the witness table must have a matching
    entry.
    """
    styles = "".join(
        f'<style:style style:name="{name}" style:family="text">'
        '<style:text-properties fo:font-weight="bold"/></style:style>'
        for name in ("CONVT-A", "CONVT-B", "CONVT-C")
    )
    body = (
        "<text:p>"
        '<text:span text:style-name="CONVT-A">a</text:span>'
        '<text:span text:style-name="CONVT-B">b</text:span>'
        '<text:span text:style-name="CONVT-C">c</text:span>'
        '<text:span text:style-name="CONVT-C">d</text:span>'
        "</text:p>"
    )
    with zipfile.ZipFile(BASE) as source:
        content = source.read("content.xml").decode()
        assert content.count(AUTO_CLOSE) == 1
        assert content.count(TEXT_CLOSE) == 1
        content = content.replace(AUTO_CLOSE, styles + AUTO_CLOSE, 1)
        content = content.replace(TEXT_CLOSE, body + TEXT_CLOSE, 1)
        _repack(source, dest, {"content.xml": content})


def build_table_row_fixture(dest: pathlib.Path) -> None:
    """Duplicate used row styles plus one orphan exercise both row-family repairs."""
    styles = "".join(
        f'<style:style style:name="{name}" style:family="table-row">'
        '<style:table-row-properties style:row-height="0.5in"/></style:style>'
        for name in ("ROWW-A", "ROWW-B", "ROWW-C", "ROWW-ORPHAN")
    )
    rows = "".join(
        f'<table:table-row table:style-name="{name}">'
        f"<table:table-cell><text:p>{text}</text:p></table:table-cell>"
        "</table:table-row>"
        for name, text in (("ROWW-A", "a"), ("ROWW-B", "b"), ("ROWW-C", "c"))
    )
    body = (
        '<table:table table:name="RowWitness"><table:table-column/>'
        + rows
        + "</table:table>"
    )
    with zipfile.ZipFile(BASE) as source:
        content = source.read("content.xml").decode()
        assert content.count(AUTO_CLOSE) == 1
        assert content.count(TEXT_CLOSE) == 1
        content = content.replace(AUTO_CLOSE, styles + AUTO_CLOSE, 1)
        content = content.replace(TEXT_CLOSE, body + TEXT_CLOSE, 1)
        _repack(source, dest, {"content.xml": content})


def build_table_column_fixture(dest: pathlib.Path) -> None:
    """Duplicate used column styles, one repeated column, and one orphan exercise both column-family repairs."""
    styles = "".join(
        f'<style:style style:name="{name}" style:family="table-column">'
        '<style:table-column-properties style:column-width="1in"/></style:style>'
        for name in ("COLW-A", "COLW-B", "COLW-C", "COLW-ORPHAN")
    )
    columns = (
        '<table:table-column table:style-name="COLW-A"/>'
        '<table:table-column table:style-name="COLW-B" table:number-columns-repeated="2"/>'
        '<table:table-column table:style-name="COLW-C"/>'
    )
    cells = "".join(
        f"<table:table-cell><text:p>{text}</text:p></table:table-cell>"
        for text in ("a", "b", "c", "d")
    )
    body = (
        '<table:table table:name="ColumnWitness">'
        + columns
        + "<table:table-row>"
        + cells
        + "</table:table-row></table:table>"
    )
    with zipfile.ZipFile(BASE) as source:
        content = source.read("content.xml").decode()
        assert content.count(AUTO_CLOSE) == 1
        assert content.count(TEXT_CLOSE) == 1
        content = content.replace(AUTO_CLOSE, styles + AUTO_CLOSE, 1)
        content = content.replace(TEXT_CLOSE, body + TEXT_CLOSE, 1)
        _repack(source, dest, {"content.xml": content})


def build_table_fixture(dest: pathlib.Path) -> None:
    """Duplicate used table styles, each table named after its own style as generators do, plus one orphan, exercise both table-family repairs."""
    styles = "".join(
        f'<style:style style:name="{name}" style:family="table">'
        '<style:table-properties style:width="4in" table:align="left"/></style:style>'
        for name in ("TABW-A", "TABW-B", "TABW-C", "TABW-ORPHAN")
    )
    body = "".join(
        f'<table:table table:name="{name}" table:style-name="{name}">'
        "<table:table-column/><table:table-row>"
        f"<table:table-cell><text:p>{text}</text:p></table:table-cell>"
        "</table:table-row></table:table>"
        for name, text in (("TABW-A", "a"), ("TABW-B", "b"), ("TABW-C", "c"))
    )
    with zipfile.ZipFile(BASE) as source:
        content = source.read("content.xml").decode()
        assert content.count(AUTO_CLOSE) == 1
        assert content.count(TEXT_CLOSE) == 1
        content = content.replace(AUTO_CLOSE, styles + AUTO_CLOSE, 1)
        content = content.replace(TEXT_CLOSE, body + TEXT_CLOSE, 1)
        _repack(source, dest, {"content.xml": content})


def build_dedup_cell_fixture(dest: pathlib.Path) -> None:
    """Two identical table-cell definitions with another style between them."""
    styles = (
        '<style:style style:name="DEDUPC-A" style:family="table-cell">'
        '<style:table-cell-properties fo:padding="0.1cm"/></style:style>'
        '<style:style style:name="DEDUPC-B" style:family="table-cell">'
        '<style:table-cell-properties fo:padding="0.2cm"/></style:style>'
        '<style:style style:name="DEDUPC-A" style:family="table-cell">'
        '<style:table-cell-properties fo:padding="0.1cm"/></style:style>'
    )
    body = (
        '<table:table table:name="DedupCell"><table:table-row>'
        '<table:table-cell table:style-name="DEDUPC-A"><text:p>a</text:p></table:table-cell>'
        '<table:table-cell table:style-name="DEDUPC-B"><text:p>b</text:p></table:table-cell>'
        "</table:table-row></table:table>"
    )
    with zipfile.ZipFile(BASE) as source:
        content = source.read("content.xml").decode()
        assert content.count(AUTO_CLOSE) == 1
        assert content.count(TEXT_CLOSE) == 1
        content = content.replace(AUTO_CLOSE, styles + AUTO_CLOSE, 1)
        content = content.replace(TEXT_CLOSE, body + TEXT_CLOSE, 1)
        _repack(source, dest, {"content.xml": content})


def build_dedup_row_fixture(dest: pathlib.Path) -> None:
    """The same duplicate-definition witness for the table-row fence."""
    styles = (
        '<style:style style:name="DEDUPR-A" style:family="table-row">'
        '<style:table-row-properties style:row-height="0.4cm"/></style:style>'
        '<style:style style:name="DEDUPR-B" style:family="table-row">'
        '<style:table-row-properties style:row-height="0.6cm"/></style:style>'
        '<style:style style:name="DEDUPR-A" style:family="table-row">'
        '<style:table-row-properties style:row-height="0.4cm"/></style:style>'
    )
    body = (
        '<table:table table:name="DedupRow">'
        '<table:table-row table:style-name="DEDUPR-A">'
        "<table:table-cell><text:p>x</text:p></table:table-cell>"
        "</table:table-row></table:table>"
    )
    with zipfile.ZipFile(BASE) as source:
        content = source.read("content.xml").decode()
        assert content.count(AUTO_CLOSE) == 1
        assert content.count(TEXT_CLOSE) == 1
        content = content.replace(AUTO_CLOSE, styles + AUTO_CLOSE, 1)
        content = content.replace(TEXT_CLOSE, body + TEXT_CLOSE, 1)
        _repack(source, dest, {"content.xml": content})


def build_dedup_column_fixture(dest: pathlib.Path) -> None:
    """The same duplicate-definition witness for the table-column fence; the
    doubly defined name's column is repeated."""
    styles = (
        '<style:style style:name="DEDUPK-A" style:family="table-column">'
        '<style:table-column-properties style:column-width="1in"/></style:style>'
        '<style:style style:name="DEDUPK-B" style:family="table-column">'
        '<style:table-column-properties style:column-width="2in"/></style:style>'
        '<style:style style:name="DEDUPK-A" style:family="table-column">'
        '<style:table-column-properties style:column-width="1in"/></style:style>'
    )
    body = (
        '<table:table table:name="DedupColumn">'
        '<table:table-column table:style-name="DEDUPK-A" table:number-columns-repeated="2"/>'
        '<table:table-column table:style-name="DEDUPK-B"/>'
        "<table:table-row>"
        "<table:table-cell><text:p>a</text:p></table:table-cell>"
        "<table:table-cell><text:p>b</text:p></table:table-cell>"
        "<table:table-cell><text:p>c</text:p></table:table-cell>"
        "</table:table-row></table:table>"
    )
    with zipfile.ZipFile(BASE) as source:
        content = source.read("content.xml").decode()
        assert content.count(AUTO_CLOSE) == 1
        assert content.count(TEXT_CLOSE) == 1
        content = content.replace(AUTO_CLOSE, styles + AUTO_CLOSE, 1)
        content = content.replace(TEXT_CLOSE, body + TEXT_CLOSE, 1)
        _repack(source, dest, {"content.xml": content})


def build_dedup_table_fixture(dest: pathlib.Path) -> None:
    """The same duplicate-definition witness for the table fence, with the
    table named after its style as generators do."""
    styles = (
        '<style:style style:name="DEDUPT-A" style:family="table">'
        '<style:table-properties style:width="4in" table:align="left"/></style:style>'
        '<style:style style:name="DEDUPT-B" style:family="table">'
        '<style:table-properties style:width="5in" table:align="left"/></style:style>'
        '<style:style style:name="DEDUPT-A" style:family="table">'
        '<style:table-properties style:width="4in" table:align="left"/></style:style>'
    )
    body = (
        '<table:table table:name="DEDUPT-A" table:style-name="DEDUPT-A">'
        "<table:table-column/><table:table-row>"
        "<table:table-cell><text:p>x</text:p></table:table-cell>"
        "</table:table-row></table:table>"
    )
    with zipfile.ZipFile(BASE) as source:
        content = source.read("content.xml").decode()
        assert content.count(AUTO_CLOSE) == 1
        assert content.count(TEXT_CLOSE) == 1
        content = content.replace(AUTO_CLOSE, styles + AUTO_CLOSE, 1)
        content = content.replace(TEXT_CLOSE, body + TEXT_CLOSE, 1)
        _repack(source, dest, {"content.xml": content})


def build_settings_fixture(dest: pathlib.Path) -> None:
    """A settings part inside the operation's deliberately narrow applicability fence."""
    settings = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<office:document-settings xmlns:office="{OFFICE[1:-1]}" office:version="1.4">'
        "<office:settings/>"
        "</office:document-settings>"
    )
    with zipfile.ZipFile(BASE) as source:
        _repack(source, dest, {"settings.xml": settings})


def build_external_leading_fixture(dest: pathlib.Path) -> None:
    """Honoured compatibility settings that turn the Word grid metrics on with external leading."""
    settings = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<office:document-settings xmlns:office="{OFFICE[1:-1]}" '
        'xmlns:config="urn:oasis:names:tc:opendocument:xmlns:config:1.0" '
        'xmlns:ooo="http://openoffice.org/2004/office" office:version="1.4">'
        '<office:settings><config:config-item-set config:name="ooo:configuration-settings">'
        '<config:config-item config:name="MsWordCompGridMetrics" config:type="boolean">true</config:config-item>'
        '<config:config-item config:name="AddExternalLeading" config:type="boolean">true</config:config-item>'
        "</config:config-item-set></office:settings>"
        "</office:document-settings>"
    )
    with zipfile.ZipFile(BASE) as source:
        _repack(source, dest, {"settings.xml": settings})


def build_layout_grid_fixture(dest: pathlib.Path) -> None:
    """A text page layout with one incomplete, arithmetically valid grid."""
    styles = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<office:document-styles xmlns:office="{OFFICE[1:-1]}" '
        f'xmlns:style="{STYLE[1:-1]}" '
        'xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" '
        'office:version="1.4">'
        "<office:font-face-decls/>"
        "<office:styles/>"
        '<office:automatic-styles><style:page-layout style:name="GridPage">'
        '<style:page-layout-properties style:layout-grid-mode="line" '
        'style:layout-grid-lines="2" fo:page-height="20pt"/>'
        "</style:page-layout></office:automatic-styles>"
        '<office:master-styles><style:master-page style:name="Standard" '
        'style:page-layout-name="GridPage"/></office:master-styles>'
        "</office:document-styles>"
    )
    with zipfile.ZipFile(BASE) as source:
        _repack(source, dest, {"styles.xml": styles})


def copy_fixture(name: str):
    def build(dest: pathlib.Path) -> None:
        shutil.copyfile(FIXTURES / name, dest)

    return build


# The witness for each (operation, styleFamily) cell. **The key set must
# equal the registry's declared Cartesian product**, enforced by
# `test_the_witness_table_key_set_equals_the_registrys_declared_cartesian_product`.
WITNESSES: dict[tuple[str, str | None], object] = {
    ("delete_unused_automatic_styles", "paragraph"): copy_fixture("REPAIR-ORPHANS.odt"),
    ("delete_unused_automatic_styles", "text"): copy_fixture("REPAIR-TEXT-ORPHANS.odt"),
    # The registry declares (delete, table-cell); this witness reuses that operation's own fixture.
    ("delete_unused_automatic_styles", "table-cell"): copy_fixture("REPAIR-CELL-DELETE-ORPHAN.odt"),
    ("delete_unused_automatic_styles", "table-row"): build_table_row_fixture,
    ("delete_unused_automatic_styles", "table-column"): build_table_column_fixture,
    ("delete_unused_automatic_styles", "table"): build_table_fixture,
    ("converge_duplicate_automatic_styles", "paragraph"): copy_fixture("REPAIR-CONVERGE.odt"),
    ("converge_duplicate_automatic_styles", "text"): build_text_converge_fixture,
    # The registry declares (converge, table-cell); this witness reuses that operation's own fixture.
    ("converge_duplicate_automatic_styles", "table-cell"): copy_fixture("REPAIR-CELL-CONVERGE-CONVERGE.odt"),
    ("converge_duplicate_automatic_styles", "table-row"): build_table_row_fixture,
    ("converge_duplicate_automatic_styles", "table-column"): build_table_column_fixture,
    ("converge_duplicate_automatic_styles", "table"): build_table_fixture,
    ("delete_duplicate_automatic_style_definitions", "table-cell"): build_dedup_cell_fixture,
    ("delete_duplicate_automatic_style_definitions", "table-row"): build_dedup_row_fixture,
    ("delete_duplicate_automatic_style_definitions", "table-column"): build_dedup_column_fixture,
    ("delete_duplicate_automatic_style_definitions", "table"): build_dedup_table_fixture,
    ("delete_unused_converted_named_styles", None): build_converted_fixture,
    ("rename_converted_named_styles", None): build_converted_fixture,
    ("bind_document_settings", None): build_settings_fixture,
    ("complete_layout_grid", None): build_layout_grid_fixture,
    ("disable_external_leading_under_word_grid_metrics", None): build_external_leading_fixture,
}


# The actual list of runs issued. Each registry-witness cell runs once
# (the request options are **mechanically round-robined** from the axis's
# Cartesian product, not hand-picked), **plus** the rename cell runs
# across the entire axis product -- because rename is the only cell whose
# response content is ever non-empty, and covering each axis only on
# empty responses would be vacuous coverage.
def planned_runs() -> list[tuple]:
    runs: list[tuple] = []
    for index, (name, family) in enumerate(DOMAIN):
        options = AXIS_PRODUCT[index % len(AXIS_PRODUCT)]
        runs.append((name, family, tuple(sorted(options.items()))))
    for options in AXIS_PRODUCT:
        key = ("rename_converted_named_styles", None, tuple(sorted(options.items())))
        if key not in runs:
            runs.append(key)
    return runs


RUNS = planned_runs()


class Cycle:
    """All the artifacts of one plan-then-commit run, shared by every test method (each witness runs only once)."""

    def __init__(self, name, family, options, source, output, plan, commit):
        self.name = name
        self.family = family
        self.options = options
        self.source = source
        self.output = output
        self.plan = plan
        self.commit = commit

    @property
    def operation(self) -> dict:
        return self.commit["result"]["operations"][0]

    @property
    def reported(self) -> list[dict]:
        return self.operation["renamed"]


class RepairRenamePairsTests(unittest.TestCase):
    temporary: tempfile.TemporaryDirectory
    cycles: dict[tuple[str, str | None], Cycle]
    derive_pairs = None

    @classmethod
    def setUpClass(cls) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            raise unittest.SkipTest("build the odf-tool binary first")
        cls.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-rename-pairs-")
        workspace = pathlib.Path(cls.temporary.name).resolve()
        (workspace / "output").mkdir()
        host = RustToolHost(ToolConfig.create(BINARY.resolve(), workspace, ROOT.resolve()))
        cls.derive_pairs = load_derive_pairs()
        cls.cycles = {}
        for run in RUNS:
            cls.cycles[run] = cls._run_cycle(host, workspace, run)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    @staticmethod
    def _request(name, family, options, source_name, output_name, source_sha256, mode,
                 plan_sha256=None) -> dict:
        target = {"documentFamily": "text", "scope": "document"}
        if family is not None:
            target["styleFamily"] = family
        # An axis value of None means the field is absent, which is itself a request shape the schema recognizes.
        emitted = {field: value for field, value in options.items() if value is not None}
        value = {
            "protocolVersion": 1,
            "requestId": f"repair-rename-pairs-{mode}",
            "action": "repair",
            "source": source_name,
            "expectedSourceSha256": source_sha256,
            "output": output_name,
            "operations": [
                {
                    "name": name,
                    "operationVersion": PRODUCTION[name],
                    "target": target,
                    "arguments": {},
                }
            ],
            "options": {**emitted, "mode": mode},
        }
        if plan_sha256 is not None:
            value["expectedPlanSha256"] = plan_sha256
        return value

    @classmethod
    def _run_cycle(cls, host, workspace, run) -> Cycle:
        """One plan-then-commit run.

        `invoke()` itself already validates the response against
        `response.schema.json`: a mismatch raises
        `HOST_RESPONSE_SCHEMA_INVALID`, so tests do not need to validate
        it again themselves.
        """
        name, family, option_items = run
        case = (name, family)
        options = dict(option_items)
        assert case in WITNESSES, (
            f"the registry declares {case} but the witness table has no entry for it -- "
            "the witness table must never be narrower than the population"
        )
        slug = "-".join([name, family or "none"]
                        + [str(value) for _, value in sorted(options.items())])
        source = workspace / f"{slug}.odt"
        output = workspace / "output" / f"{slug}.odt"
        WITNESSES[case](source)
        source_sha256 = hashlib.sha256(source.read_bytes()).hexdigest()
        plan = host.invoke(
            cls._request(name, family, options, source.name, f"output/{output.name}",
                         source_sha256, "plan")
        )
        assert plan.exit_code == 0, plan.response
        commit = host.invoke(
            cls._request(name, family, options, source.name, f"output/{output.name}",
                         source_sha256, "commit",
                         plan_sha256=plan.response["result"]["planSha256"])
        )
        assert commit.exit_code == 0, commit.response
        return Cycle(name, family, options, source, output, plan.response, commit.response)

    # ---- Where the instrument is defined -------------------------------------------------

    def introduced_names(self, cycle: Cycle) -> set[str]:
        """Named styles present in the output's `office:styles` but absent from the input's.

        **An instrument with no precondition**: it does not need the
        declaration count or site keys to line up before and after the
        rewrite, so it stays usable on cells where `oracle_domain()` is
        undefined. Renaming is the only way to introduce a new name (new
        names are drawn from outside the occupied set), so this set is
        exactly that run's `newName` set.
        """
        before = {entry["name"] for entry in self.derive_pairs.declarations(str(cycle.source))}
        after = {entry["name"] for entry in self.derive_pairs.declarations(str(cycle.output))}
        return after - before

    def oracle_domain(self, cycle: Cycle) -> list[dict] | None:
        """Return the independently derived sequence; return `None` where the instrument is undefined on this witness.

        The two kinds of "undefined" are handled separately, for
        different reasons:

        * **`office:styles` contains character data** ⇒ the two sides'
          index definitions are no longer equal. This is a property of
          the witness itself, and every witness in this file is under our
          control, so it is a **hard failure** — an instrument must not
          report the object wrong where it is itself undefined.
        * **The declaration count or site keys change across the
          rewrite** ⇒ `derive_pairs.py`'s position-by-position comparison
          precondition does not hold (`delete_unused_converted_named_styles`
          deletes declarations). This is a property of the operation, so
          it is honestly recorded as undefined and returns `None`;
          non-vacuousness is carried by other witnesses.
        """
        for path in (cycle.source, cycle.output):
            self.assertFalse(
                styles_holder_has_character_data(path),
                f"{path.name}'s office:styles contains character data: "
                "derive_pairs.py's element order and declaration_site_key()'s "
                "full-child-node order are no longer equal, so the instrument "
                "is undefined here -- this is a defect in the witness, not in the response",
            )
        before = self.derive_pairs.declarations(str(cycle.source))
        after = self.derive_pairs.declarations(str(cycle.output))
        if len(before) != len(after):
            return None
        out = []
        for a, b in zip(before, after):
            if (a["qname"], a["family"], a["order"]) != (b["qname"], b["family"], b["order"]):
                return None
            if a["name"] != b["name"]:
                out.append({"site": site_key(a), "oldName": a["name"], "newName": b["name"]})
        return out

    # ---- Criteria -------------------------------------------------------

    def test_the_witness_table_key_set_equals_the_registrys_declared_cartesian_product(self) -> None:
        """The population is the registry, not a hand-copied table; the witness table must never be narrower than the population."""
        self.assertEqual(
            sorted(WITNESSES, key=lambda item: (item[0], item[1] or "")),
            DOMAIN,
            "the registry's declared (production repair operations x styleFamily) "
            "changed: register a witness input for the new cell -- this criterion's "
            "non-vacuousness rests on this table, and its key set is dictated by "
            "the registry, not chosen by whoever drafts this file",
        )
        self.assertTrue(DOMAIN, "the population must not be empty")

    def test_every_witnesss_commit_response_carries_renamed(self) -> None:
        """`required` (the commit variant) plus the host's response-schema validation.

        Population form two (the registry's Cartesian product): each
        cell has one witness that actually issues a commit.
        """
        for run in RUNS:
            with self.subTest(operation=run[0], styleFamily=run[1], options=run[2]):
                operation = self.cycles[run].operation
                self.assertEqual(operation["status"], "applied")
                self.assertIn("renamed", operation, "the required field must be present")

    def test_renameds_newname_set_equals_the_names_the_artifact_introduced(self) -> None:
        """The first conjunct of the faithfulness criterion: **no precondition**, holds for every witness cell.

        The empty sequence for non-rename operations is therefore
        **measured**, not a hand-written assertion in this file -- a
        hand-written one would need a list of which operations rename,
        and the members of that list could change without anyone editing
        it.
        """
        for run in RUNS:
            with self.subTest(operation=run[0], styleFamily=run[1], options=run[2]):
                cycle = self.cycles[run]
                self.assertEqual(
                    {pair["newName"] for pair in cycle.reported},
                    self.introduced_names(cycle),
                    "the newName set reported in the response must equal the set of "
                    "named styles the output artifact introduces relative to the "
                    "input -- reporting more invents styles, reporting fewer omits them",
                )

    def test_the_renamed_sequence_equals_the_independently_derived_one_wherever_the_instrument_is_defined(self) -> None:
        """The second conjunct of the faithfulness criterion: faithful to the artifact, item by item, in order.

        The quantified domain is **every** witness, not a hand-picked
        rename operation.
        """
        defined = 0
        non_empty = 0
        for run in RUNS:
            with self.subTest(operation=run[0], styleFamily=run[1], options=run[2]):
                cycle = self.cycles[run]
                derived = self.oracle_domain(cycle)
                if derived is None:
                    continue
                defined += 1
                non_empty += 1 if derived else 0
                # Sequence equality: order-sensitive and multiplicity-sensitive.
                # Comparing as a set() would let reordering and duplication through.
                self.assertEqual(
                    cycle.reported,
                    derived,
                    "the sequence reported in the response must equal, item by item, "
                    "the one independently derived from the input and output artifacts",
                )
        self.assertGreaterEqual(defined, 2, "fewer than two witnesses have the instrument defined; the criterion is nearly vacuous")
        self.assertGreaterEqual(non_empty, 1, "no witness produced a non-empty sequence; the criterion is vacuous")

    def test_the_witness_sequence_has_ordering_discriminating_power_and_scale(self) -> None:
        """Non-vacuousness condition: the witness sequence must be able to distinguish engine order from a sorted order.

        The field set comes from `response.schema.json`
        (`additionalProperties: false` makes it closed), and each field
        is asserted to differ from engine order both ascending and
        descending. Without this, `sort_by(<any field>)` would be the
        identity on the witness, and the criterion would pass vacuously
        against it.
        """
        witnesses = [cycle for cycle in self.cycles.values() if len(cycle.reported) >= 2]
        self.assertTrue(witnesses, "no witness has a sequence of length >= 2")
        largest = max(witnesses, key=lambda cycle: len(cycle.reported))
        reported = largest.reported
        self.assertGreaterEqual(
            len(reported),
            WITNESS_MIN_PAIRS,
            f"the largest witness has only {len(reported)} pairs -- the shorter "
            f"the sequence, the more transformations act as the identity on it; "
            f"this gate requires at least {WITNESS_MIN_PAIRS} pairs",
        )
        for pair in reported:
            self.assertEqual(
                tuple(sorted(pair)),
                tuple(sorted(PAIR_KEYS)),
                "the element's field set must equal the one declared by the schema",
            )
        for key in PAIR_KEYS:
            with self.subTest(field=key):
                self.assertNotEqual(
                    reported,
                    sorted(reported, key=lambda pair: pair[key]),
                    f"the witness sequence is exactly ascending order by {key} ⇒ sort_by({key}) would be the identity on it",
                )
                self.assertNotEqual(
                    reported,
                    sorted(reported, key=lambda pair: pair[key], reverse=True),
                    f"the witness sequence is exactly descending order by {key} ⇒ reverse sorting would be the identity on it",
                )

    def test_the_site_key_is_a_pure_function_of_derive_pairs_output(self) -> None:
        """The conversion layer under test, pinned on its own -- no test had exercised it before."""
        cycle = max(self.cycles.values(), key=lambda item: len(item.reported))
        self.assertFalse(
            styles_holder_has_character_data(cycle.source),
            "the witness's office:styles contains character data ⇒ the "
            "conversion layer's two sides define different indices, so "
            "this assertion is undefined here (same as oracle_domain())",
        )
        reported = cycle.reported
        before = self.derive_pairs.declarations(str(cycle.source))
        by_name = {entry["name"]: entry for entry in before}
        self.assertTrue(reported, "this case must have rename pairs, or the assertions below are vacuous")
        for pair in reported:
            source = by_name[pair["oldName"]]
            self.assertEqual(
                pair["site"],
                "styles.xml|{}|{}|{}".format(
                    source["qname"], source["family"] or "", source["order"]
                ),
                "site's three components must each match derive_pairs's qname/family/order",
            )
            self.assertEqual(pair["site"], site_key(source))

    def test_every_enum_value_of_the_request_options_is_exercised_on_a_nonempty_response(self) -> None:
        """The third axis of the existence criterion: the witness's **entire request shape**, not just the input document.

        Two layers of assertion, and the second is the one with teeth:

        1. Every value of every axis (parsed from the request schema) is
           emitted at least once;
        2. **and at least one of those times is on a response where
           `renamed` is non-empty** -- covering each axis only on cells
           whose sequence is always empty is vacuous coverage, and an
           engine change that emitted an empty sequence for anything
           other than `strict-odf` would pass the whole batch.
        """
        issued: dict[str, set] = {field: set() for field in REQUEST_AXES}
        non_empty: dict[str, set] = {field: set() for field in REQUEST_AXES}
        for cycle in self.cycles.values():
            for field in REQUEST_AXES:
                value = cycle.options.get(field)
                issued[field].add(value)
                if cycle.reported:
                    non_empty[field].add(value)
        for field, values in REQUEST_AXES.items():
            with self.subTest(axis=field):
                self.assertEqual(
                    issued[field], set(values),
                    f"the request schema's {field} axis has a value that was never "
                    "exercised -- axis values are parsed from the schema, so adding "
                    "one without updating the witnesses turns this red",
                )
                self.assertEqual(
                    non_empty[field], set(values),
                    f"the {field} axis has a value that was only ever exercised on "
                    "an empty-sequence response -- that is vacuous coverage, and "
                    "would not catch a change that clears the field under a "
                    "particular option",
                )

    def test_the_witness_covers_every_old_name_shape_and_new_name_arm_it_constructs(self) -> None:
        """Non-vacuousness for the faithfulness criterion: the witness must contain all three old-name shapes and both new-name arms at once.

        Without this, a filter such as
        `.filter(|s| s.old_name.starts_with("WW8Num"))` would be the
        identity at the serialization boundary, and every criterion would
        stay green while two existing engine branches were silently
        dropped.

        **The closedness of this assertion**: the shapes and arms are
        defined in this file, and the witness is also generated by this
        file, so membership can only change by editing this file. What is
        a mirror is the **correspondence** between these tables and the
        two code populations in `repair.rs`, which is logged as a known
        residual and is not what this assertion checks.
        """
        reported = [pair for cycle in self.cycles.values() for pair in cycle.reported]
        self.assertTrue(reported, "there is no non-empty response at all, so this assertion would be vacuous")
        for label, predicate in OLD_NAME_SHAPES.items():
            with self.subTest(oldNameShape=label):
                self.assertTrue(
                    any(predicate(pair["oldName"]) for pair in reported),
                    f"the witness has no old name of shape {label} -- that branch is invisible to this criterion",
                )
        for label, predicate in NEW_NAME_ARMS.items():
            with self.subTest(newNameArm=label):
                self.assertTrue(
                    any(predicate(pair["newName"]) for pair in reported),
                    f"the witness never exercises the {label} new-name arm -- that arm is invisible to this criterion",
                )

    def test_the_plan_response_does_not_carry_renamed(self) -> None:
        """Commit-only. The plan-side schema is unchanged, byte for byte, so carrying it there would violate the schema."""
        for run in RUNS:
            with self.subTest(operation=run[0], styleFamily=run[1], options=run[2]):
                self.assertNotIn(
                    "renamed",
                    self.cycles[run].plan["result"]["operations"][0],
                    "the plan side must not carry it -- `applied = "
                    "normalized.clone()` means a plan reused as a commit "
                    "payload necessarily carries the predicted value from "
                    "the plan run, and that run has no unique referent "
                    "under the dual payload",
                )


# ---- The `renamed` in the response must be the value the postcondition actually checked --------------------------
#
# Inserting
# `retain(|item| item["oldName"] != "WW_ISOLATING")` **after** the
# engine's postcondition check but before constructing the success
# result left the workspace and host suites fully green, yet on an
# isolated fixture the commit still reported `success` while `renamed`
# silently dropped from 99 to 98 -- the postcondition checks the applied
# value, but that value is then moved into a separate, mutable result
# before being emitted, and a rewrite between the two escapes the check.
#
# This section's witness swaps `WW_A1` from the main witness above for
# `WW_ISOLATING` -- a name that appears in **none** of that witness's
# declarations (pinned by
# `test_the_isolating_name_is_not_in_the_main_witness`), so the
# mutation's predicate is not the identity on this witness. The
# instrument is the same one used for faithfulness above:
# `derive_pairs.py` independently derives the rename sequence from the
# input and output artifacts; the pair the engine would drop is still
# renamed in the artifact, so a difference of even one pair turns this
# red.
ISOLATING_OLD_NAME = "WW_ISOLATING"
ISOLATING_REPLACED = "WW_A1"


def build_isolating_fixture(dest: pathlib.Path) -> None:
    """On top of `build_converted_fixture`, swap both the declaration and reference of `WW_A1` for `WW_ISOLATING`."""
    build_converted_fixture(dest)
    replacement = dest.with_suffix(".replacement.odt")
    needle = f'"{ISOLATING_REPLACED}"'
    with zipfile.ZipFile(dest) as source:
        styles = source.read("styles.xml").decode()
        content = source.read("content.xml").decode()
        assert styles.count(needle) == 1 and content.count(needle) == 1, (
            f"{needle} must appear exactly once in each of styles.xml and content.xml for the replacement to be isolated"
        )
        _repack(source, replacement, {
            "styles.xml": styles.replace(needle, f'"{ISOLATING_OLD_NAME}"', 1),
            "content.xml": content.replace(needle, f'"{ISOLATING_OLD_NAME}"', 1),
        })
    replacement.replace(dest)


class IsolatingRenamePairsTests(unittest.TestCase):
    """The commit response's `renamed` equals, item by item, the artifact's independently derived sequence -- on the isolating witness.

    **Separate** from `RepairRenamePairsTests`: that class's statistics
    (axis coverage, shape coverage, scale) are all built on `WITNESSES`/
    `RUNS`, which are keyed to the registry's mandatory key set, and this
    witness does not enter that population. The instrument is shared,
    though (`oracle_domain`/`introduced_names` are taken directly from
    that class rather than copied again).
    """

    oracle_domain = RepairRenamePairsTests.oracle_domain
    introduced_names = RepairRenamePairsTests.introduced_names

    @classmethod
    def setUpClass(cls) -> None:
        if not BINARY.is_absolute() or not BINARY.is_file():
            raise unittest.SkipTest("build the odf-tool binary first")
        cls.temporary = tempfile.TemporaryDirectory(prefix="odf-rs-rename-isolating-")
        workspace = pathlib.Path(cls.temporary.name).resolve()
        (workspace / "output").mkdir()
        host = RustToolHost(ToolConfig.create(BINARY.resolve(), workspace, ROOT.resolve()))
        cls.derive_pairs = load_derive_pairs()
        cls.source = workspace / "isolating.odt"
        cls.output = workspace / "output" / "isolating.odt"
        build_isolating_fixture(cls.source)
        source_sha256 = hashlib.sha256(cls.source.read_bytes()).hexdigest()
        name = "rename_converted_named_styles"
        options = {"validationProfile": "strict-odf", "odfVersion": "1.4"}
        request = RepairRenamePairsTests._request
        cls.plan = host.invoke(request(
            name, None, options, cls.source.name, f"output/{cls.output.name}",
            source_sha256, "plan",
        ))
        plan_sha256 = cls.plan.response.get("result", {}).get("planSha256")
        cls.commit = host.invoke(request(
            name, None, options, cls.source.name, f"output/{cls.output.name}",
            source_sha256, "commit", plan_sha256=plan_sha256,
        ))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def cycle(self) -> Cycle:
        """plan and commit must both succeed -- a rewrite blocked by the
        engine's postcondition (`TOOL_INTERNAL_FAILURE`) should turn this
        test red, not become an error inside `setUpClass`."""
        self.assertEqual(self.plan.exit_code, 0, self.plan.response)
        self.assertEqual(self.commit.exit_code, 0, self.commit.response)
        return Cycle("rename_converted_named_styles", None, {}, self.source, self.output,
                     self.plan.response, self.commit.response)

    def test_the_isolating_name_is_not_in_the_main_witness(self) -> None:
        """The precondition for this section to exist: the mutation's predicate must not be the identity on the main witness. Pin it."""
        declared, _ = converted_declarations()
        names = {name for name, _ in declared}
        self.assertNotIn(ISOLATING_OLD_NAME, names)
        self.assertIn(ISOLATING_REPLACED, names)

    def test_the_responses_renamed_equals_the_independently_derived_sequence_item_by_item(self) -> None:
        """The red case this section exists to catch: a rewrite between the postcondition check and the response would leave the response with 98 pairs while the artifact actually changed 99."""
        cycle = self.cycle()
        derived = self.oracle_domain(cycle)
        self.assertIsNotNone(derived, "renaming neither adds nor removes declarations, so the instrument must be defined here")
        self.assertGreaterEqual(
            len(derived), WITNESS_MIN_PAIRS,
            "the isolating witness's scale must not fall below the main witness's threshold",
        )
        self.assertIn(
            ISOLATING_OLD_NAME, {pair["oldName"] for pair in derived},
            "the artifact must genuinely have renamed WW_ISOLATING, or the mutation's predicate is still the identity here",
        )
        # Sequence equality: order-sensitive and multiplicity-sensitive (same as the main faithfulness criterion).
        self.assertEqual(
            cycle.reported, derived,
            "the sequence reported in the response must equal, item by item, the "
            "one independently derived from the input and output artifacts -- any "
            "rewrite of `renamed` after the postcondition check turns this red",
        )
        self.assertEqual(
            {pair["newName"] for pair in cycle.reported},
            self.introduced_names(cycle),
        )


class RequestOptionAxisClassificationTests(unittest.TestCase):
    """Measures `request_option_axes()`'s classification, shape by shape -- **needs no host binary**.

    Witnesses are always **synthetic**: field names use a `probe*`
    prefix that appears nowhere in the request schema, so a pass can
    never be a coincidental hit on a real field (if a witness were taken
    from the real schema, an allow-list could grow to fit any real
    triple, and what would be measured is no longer the classification
    rule).
    """

    @staticmethod
    def _options(properties: dict, required: tuple[str, ...] = ()) -> dict:
        return {"properties": properties, "required": list(required)}

    def test_a_nonrequired_const_is_a_two_valued_axis(self) -> None:
        """The red case this round exists to catch: before the fix, this was red because that property silently had no entry in `axes`.

        A non-required `const`'s request-shape value space is the two
        points "present/absent", the same shape as the absent value an
        `enum` branch already models; skipping it removes two sendable
        shapes from the coverage population without leaving a trace.
        """
        axes = request_option_axes(self._options({
            "probeAudit": {"const": "suppress"},
            "probeProfile": {"enum": ["x", "y"]},
        }, required=("probeProfile",)))
        self.assertIn(
            "probeAudit", axes,
            "a non-required const property silently dropped out of the coverage population",
        )
        self.assertEqual(
            axes["probeAudit"], ["suppress", None],
            "both of a non-required const's sendable shapes (present/absent) must become axis values",
        )

    def test_a_required_const_is_not_an_axis(self) -> None:
        """Control case: a required `const` has exactly one shape and is always emitted, so treating it as an axis would create a false coverage obligation."""
        axes = request_option_axes(self._options({
            "probeMode": {"const": "commit"},
            "probeProfile": {"enum": ["x"]},
        }, required=("probeMode", "probeProfile")))
        self.assertNotIn("probeMode", axes)

    def test_an_unclassifiable_shape_still_fails_loudly(self) -> None:
        """Totality is not loosened by this fix: `$ref`/`allOf` must still be an assertion failure, not a silent skip."""
        for shape in ({"$ref": "#/$defs/probeAxis"}, {"allOf": [{"enum": ["l", "r"]}]}):
            with self.subTest(shape=next(iter(shape))):
                with self.assertRaises(AssertionError):
                    request_option_axes(self._options({
                        "probeUnclassifiable": shape,
                        "probeProfile": {"enum": ["x"]},
                    }, required=("probeProfile",)))


if __name__ == "__main__":
    unittest.main()
