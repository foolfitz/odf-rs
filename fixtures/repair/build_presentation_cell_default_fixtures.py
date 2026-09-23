#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build synthetic presentation table-cell-default repair fixtures."""

import copy
import hashlib
import json
import pathlib
import zipfile


BASES = tuple(pathlib.Path("fixtures/operations").rglob("OPERATIONS-ODP-MIN.odp"))
if len(BASES) != 1:
    raise RuntimeError(f"expected one package base, found {len(BASES)}")
BASE = BASES[0]
BASE_SHA256 = "a90d03be1cd89f4960e97e1e036ae6431dc06c5c5693837da27e88ee70544245"
OUTPUT = pathlib.Path("fixtures/repair")
LOCK = OUTPUT / "fixtures-lock.json"

NS = (
    'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
    'xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" '
    'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" '
    'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
    'xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" '
    'xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" '
    'xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"'
)


def cell_style(name: str, padding: str) -> str:
    return (
        f'<style:style style:name="{name}" style:family="table-cell">'
        f'<style:table-cell-properties fo:padding="{padding}"/>'
        "</style:style>"
    )


def document(styles: str, table: str) -> bytes:
    automatic = '<style:style style:name="dp1" style:family="drawing-page"/>' + styles
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<office:document-content {NS} office:version="1.4">'
        f"<office:automatic-styles>{automatic}</office:automatic-styles>"
        '<office:body><office:presentation><draw:page draw:name="page1" '
        'draw:style-name="dp1" draw:master-page-name="Default">'
        '<draw:frame draw:name="table-frame" draw:layer="layout" '
        'svg:x="1cm" svg:y="1cm" svg:width="12cm" svg:height="8cm">'
        f"{table}</draw:frame></draw:page></office:presentation></office:body>"
        "</office:document-content>"
    ).encode()


FIXTURES = {
    "REPAIR-CELL-DEFAULT-CONVERGE.odp": lambda: document(
        cell_style("C1", "0.1cm") + cell_style("C2", "0.1cm"),
        '<table:table table:name="Table1">'
        '<table:table-column table:default-cell-style-name="C1"/>'
        '<table:table-row table:default-cell-style-name="C2">'
        "<table:table-cell><text:p>x</text:p></table:table-cell>"
        "</table:table-row>"
        '<table:table-row table:default-cell-style-name="">'
        '<table:table-cell table:style-name="C1"><text:p>y</text:p></table:table-cell>'
        "</table:table-row></table:table>",
    ),
    "REPAIR-CELL-DEFAULT-DELETE.odp": lambda: document(
        cell_style("Kept", "0.1cm") + cell_style("Orphan", "0.2cm"),
        '<table:table table:name="Table1">'
        '<table:table-row table:default-cell-style-name="Kept">'
        "<table:table-cell><text:p>x</text:p></table:table-cell>"
        "</table:table-row></table:table>",
    ),
}


def repackage(content: bytes, target: pathlib.Path) -> None:
    with zipfile.ZipFile(BASE) as source:
        infos = source.infolist()
        payloads = {info.filename: source.read(info.filename) for info in infos}
    with zipfile.ZipFile(target, "w") as output:
        for info in infos:
            copied = copy.copy(info)
            data = content if info.filename == "content.xml" else payloads[info.filename]
            copied.file_size = len(data)
            output.writestr(copied, data, compress_type=info.compress_type)


def main() -> int:
    if hashlib.sha256(BASE.read_bytes()).hexdigest() != BASE_SHA256:
        raise RuntimeError("package base does not match its pinned digest")
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    for name, builder in sorted(FIXTURES.items()):
        target = OUTPUT / name
        repackage(builder(), target)
        payload = target.read_bytes()
        lock["fixtures"][name] = {
            "bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }
        print(f"{target} {len(payload)} {lock['fixtures'][name]['sha256']}")
    LOCK.write_text(
        json.dumps(lock, ensure_ascii=False, indent=1) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
