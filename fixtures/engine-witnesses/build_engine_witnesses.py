#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build the RELAX NG engine witness fixtures.

Each fixture replaces only ``content.xml`` of a pinned minimal package that
is valid under both profiles; every other entry, with its ZIP metadata, is
copied unchanged. The witnesses pin what the engine must decide:

- ``WITNESS-ANYURI-*``: four ``xlink:href`` values that are valid
  ``anyURI``: an unencoded non-ASCII fragment, a ``%hh`` fragment, a
  ``mailto:`` whose fragment mixes both, and a query-only ``?x``. The
  previous engine rejected each of them (its error was in fragments: the
  same mix in a query passed).
- ``WITNESS-CELL-ADDRESS-DOLLAR.ods``: cell and range addresses with ``$``,
  which an XSD pattern takes literally.
- ``WITNESS-LIMIT-*``: a part that runs into one of the engine's own limits
  before any error: derived patterns, attributes of one element (300
  foreign attributes: an error under ``strict-odf``, but the engine stops
  at the 257th before it checks any; ``extended-odf`` filters them out), one
  attribute value over 8 MiB, one typed text node (``office:binary-data``)
  over 8 MiB. Apart from that, each part is valid. (The fifth limit,
  nesting depth, is beyond the package reader's own depth limit and is
  witnessed at the adapter level in odf-relaxng's tests.)
- ``WITNESS-LIMIT-ATTRIBUTE-VALUE.odt`` and ``WITNESS-LIMIT-TEXT.odt``: the
  exceptions. They are over 1 MiB, the limit when they were made, and are
  valid now that it is 8 MiB. The ``-8MIB`` files took their place.
- ``WITNESS-ERROR-THEN-LIMIT.odt``: a real error before the same long
  sequence of styles. The part stays invalid when the pattern table fills.

Megabytes of one repeated character compress past the package reader's
1000:1 ratio limit, so those parts also carry paragraphs of pseudo-random
letters; the script checks every entry's ratio. Deterministic: a fixed
seed, no network, no corpus. Writes the fixtures and fixtures-lock.json;
with ``--parts DIR`` it also writes each witness's content.xml there.
"""

from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import random
import sys
import zipfile

OUTPUT_DIR = pathlib.Path("fixtures/engine-witnesses")
LOCK = OUTPUT_DIR / "fixtures-lock.json"
BASES = {
    "odt": pathlib.Path("fixtures/corpus/CORPUS-ODT-MIN.odt"),
    "ods": pathlib.Path("fixtures/corpus/CORPUS-ODS-MIN.ods"),
}
MIB = 1024 * 1024
MAX_RATIO = 500

NS = (
    'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
    'xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" '
    'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" '
    'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
    'xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" '
    'xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" '
    'xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" '
    'xmlns:xlink="http://www.w3.org/1999/xlink" '
    'xmlns:x="urn:example:foreign"'
)


def content(body: str, styles: str = "", family: str = "text") -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<office:document-content {NS} office:version="1.4">'
        f"<office:automatic-styles>{styles}</office:automatic-styles>"
        f"<office:body><office:{family}>{body}</office:{family}></office:body>"
        "</office:document-content>"
    ).encode("utf-8")


def link(href: str) -> bytes:
    return content(f'<text:p><text:a xlink:type="simple" xlink:href="{href}">x</text:a></text:p>')


def filler(seed: int) -> str:
    """A paragraph of pseudo-random letters that keeps the deflate ratio low."""
    rng = random.Random(seed)
    letters = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz ") for _ in range(8_000))
    return f"<text:p>{letters}</text:p>"


def cell_addresses() -> bytes:
    named = (
        "<table:named-expressions>"
        '<table:named-range table:name="Range1" table:base-cell-address="$Sheet1.$A$1" '
        'table:cell-range-address="$Sheet1.$A$1:.$B$2"/>'
        "</table:named-expressions>"
    )
    table = (
        '<table:table table:name="Sheet1"><table:table-column/>'
        "<table:table-row><table:table-cell/></table:table-row></table:table>"
    )
    return content(table + named, family="spreadsheet")


# Valid paragraph and text properties, each with its values or a format.
PARAGRAPH = {
    "fo:margin-left": "cm", "fo:margin-right": "cm", "fo:margin-top": "cm",
    "fo:margin-bottom": "cm", "fo:text-indent": "cm", "fo:line-height": "%",
    "fo:padding": "cm", "fo:widows": "n", "fo:orphans": "n",
    "fo:text-align": ["start", "end", "left", "right", "center", "justify"],
    "fo:keep-with-next": ["auto", "always"],
    "fo:break-before": ["auto", "column", "page"],
    "fo:background-color": ["transparent", "#ff0000", "#00ff00", "#0000ff"],
    "style:auto-text-indent": ["true", "false"],
}
TEXT = {
    "style:font-size-asian": "pt", "style:font-size-complex": "pt",
    "style:font-weight-asian": ["normal", "bold"], "style:font-weight-complex": ["normal", "bold"],
    "style:font-style-asian": ["normal", "italic"], "style:font-style-complex": ["normal", "italic"],
    "style:font-name": ["A", "B"], "style:font-name-asian": ["A", "B"],
    "style:font-name-complex": ["A", "B"], "style:text-line-through-style": ["none", "solid"],
    "fo:font-size": "pt", "fo:letter-spacing": "cm", "style:text-position": "%",
    "fo:font-weight": ["normal", "bold", "100", "400", "700", "900"],
    "fo:font-style": ["normal", "italic", "oblique"],
    "fo:color": ["#000000", "#ffffff", "#123456"],
    "style:text-underline-style": ["none", "solid", "dotted", "dash", "wave"],
    "fo:language": ["en", "zh", "de", "fr"],
    "fo:country": ["US", "TW", "DE", "FR"],
    "fo:font-variant": ["normal", "small-caps"],
    "fo:text-transform": ["none", "lowercase", "uppercase", "capitalize"],
    "fo:hyphenate": ["true", "false"],
    "style:letter-kerning": ["true", "false"],
}


def properties(rng: random.Random, table: dict) -> str:
    names = rng.sample(sorted(table), rng.randint(1, len(table)))
    values = []
    for name in names:
        kind = table[name]
        if isinstance(kind, list):
            value = rng.choice(kind)
        elif kind == "n":
            value = str(rng.randint(1, 9))
        elif kind == "%":
            value = f"{rng.randint(50, 200)}%"
        elif kind == "pt":
            value = f"{rng.randint(6, 72)}pt"
        else:
            value = f"{rng.randint(0, 40) / 10}{kind}"
        values.append(f'{name}="{value}"')
    return " ".join(values)


def many_patterns(count: int = 3_500, seed: int = 1, *, error_first: bool = False) -> bytes:
    """Styles whose properties are random subsets in random order: each
    combination makes the engine derive new patterns, eventually filling
    its 1,048,576-entry table."""
    rng = random.Random(seed)
    styles = "".join(
        f'<style:style style:name="P{index}" style:family="paragraph">'
        f"<style:paragraph-properties {properties(rng, PARAGRAPH)}/>"
        f"<style:text-properties {properties(rng, TEXT)}/></style:style>"
        for index in range(count)
    )
    body = "".join(f'<text:p text:style-name="P{index}">x</text:p>' for index in range(0, count, 7))
    if error_first:
        styles = "<text:no-such-element/>" + styles
    return content(body, styles)


def many_attributes(count: int = 300) -> bytes:
    attributes = "".join(f' x:a{index}="v"' for index in range(count))
    return content(f"<text:p{attributes}>x</text:p>")


def long_value(limit: int = MIB, fillers: int = 1) -> bytes:
    name = "S" + "a" * limit
    letters = "".join(filler(2 + index) for index in range(fillers))
    return content(f'<text:p text:style-name="{name}">x</text:p>{letters}')


def long_text(limit: int = MIB, fillers: int = 1) -> bytes:
    """Only typed text is buffered whole by the engine, so the long text
    node is base64 data, as an image embedded in the part would be."""
    data = "A" * (limit + 4)
    frame = (
        '<text:p><draw:frame draw:name="F1" text:anchor-type="as-char" '
        'svg:width="1cm" svg:height="1cm"><draw:image>'
        f"<office:binary-data>{data}</office:binary-data>"
        "</draw:image></draw:frame></text:p>"
    )
    return content(frame + "".join(filler(3 + index) for index in range(fillers)))


WITNESSES = {
    "WITNESS-ANYURI-FRAGMENT-RAW.odt": ("odt", lambda: link("#_臨床試驗受試者說明及同意書")),
    "WITNESS-ANYURI-FRAGMENT-PCT.odt": ("odt", lambda: link("#%E7%AB%A0")),
    "WITNESS-ANYURI-MAILTO-MIXED.odt": (
        "odt",
        lambda: link("mailto:info@example.com#中文%E5%95%8F%E9%A1%8C"),
    ),
    "WITNESS-ANYURI-QUERY.odt": ("odt", lambda: link("?x")),
    "WITNESS-CELL-ADDRESS-DOLLAR.ods": ("ods", cell_addresses),
    "WITNESS-LIMIT-PATTERNS.odt": ("odt", many_patterns),
    "WITNESS-LIMIT-ATTRIBUTES.odt": ("odt", many_attributes),
    "WITNESS-LIMIT-ATTRIBUTE-VALUE.odt": ("odt", long_value),
    "WITNESS-LIMIT-TEXT.odt": ("odt", long_text),
    "WITNESS-LIMIT-ATTRIBUTE-VALUE-8MIB.odt": ("odt", lambda: long_value(8 * MIB, 3)),
    "WITNESS-LIMIT-TEXT-8MIB.odt": ("odt", lambda: long_text(8 * MIB, 3)),
    "WITNESS-ERROR-THEN-LIMIT.odt": ("odt", lambda: many_patterns(error_first=True)),
}


def repackage(base: pathlib.Path, part: bytes, target: pathlib.Path) -> None:
    with zipfile.ZipFile(base) as source:
        infos = source.infolist()
        payloads = {info.filename: source.read(info.filename) for info in infos}
    with zipfile.ZipFile(target, "w") as output:
        for info in infos:
            copied = copy.copy(info)
            data = part if info.filename == "content.xml" else payloads[info.filename]
            copied.file_size = len(data)
            output.writestr(copied, data, compress_type=info.compress_type)
    with zipfile.ZipFile(target) as written:
        for info in written.infolist():
            if info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
                raise SystemExit(f"{target}: {info.filename} compresses beyond {MAX_RATIO}:1")


def main() -> int:
    if not all(base.is_file() for base in BASES.values()):
        raise SystemExit("run this recipe from the repository root")
    parts_dir = None
    if sys.argv[1:2] == ["--parts"]:
        parts_dir = pathlib.Path(sys.argv[2])
        parts_dir.mkdir(parents=True, exist_ok=True)
    fixtures = {}
    for name, (kind, build) in sorted(WITNESSES.items()):
        part = build()
        target = OUTPUT_DIR / name
        repackage(BASES[kind], part, target)
        payload = target.read_bytes()
        fixtures[name] = {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
        if parts_dir is not None:
            (parts_dir / (name.rsplit(".", 1)[0] + ".content.xml")).write_bytes(part)
        print(f"{target} {len(payload)} {fixtures[name]['sha256']}")
    lock = {
        "schemaVersion": 1,
        "revision": "2026-12-23.1",
        "bases": {
            kind: {"path": str(base), "sha256": hashlib.sha256(base.read_bytes()).hexdigest()}
            for kind, base in sorted(BASES.items())
        },
        "fixtures": fixtures,
        "note": "Synthetic fixtures; they carry no claim about any real-world document. "
        "Rebuild with fixtures/engine-witnesses/build_engine_witnesses.py; the module "
        "docstring says what each one witnesses.",
    }
    LOCK.write_text(json.dumps(lock, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
