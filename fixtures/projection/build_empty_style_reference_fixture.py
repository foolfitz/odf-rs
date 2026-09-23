#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build the synthetic presentation empty-style-reference fixture."""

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
OUTPUT = pathlib.Path("fixtures/projection")
TARGET = OUTPUT / "SYN-PRESENTATION-EMPTY-STYLE-REFERENCES.odp"
LOCK = OUTPUT / "fixtures-lock.json"

NS = (
    'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
    'xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" '
    'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" '
    'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
    'xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" '
    'xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" '
    'xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" '
    'xmlns:xlink="http://www.w3.org/1999/xlink"'
)


CONTENT = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    f'<office:document-content {NS} office:version="1.4">'
    '<office:automatic-styles><style:style style:name="dp1" '
    'style:family="drawing-page"/></office:automatic-styles>'
    '<office:body><office:presentation><draw:page draw:name="page1" '
    'draw:style-name="dp1">'
    '<draw:frame draw:name="text-frame" draw:layer="layout" '
    'svg:x="1cm" svg:y="1cm" svg:width="8cm" svg:height="3cm">'
    '<draw:text-box><text:p text:style-name="" text:cond-style-name="">'
    'plain <text:a xlink:href="https://example.invalid" text:style-name="" '
    'text:visited-style-name="">link</text:a></text:p>'
    '<text:p text:style-name="NoList">list reset</text:p></draw:text-box></draw:frame>'
    '<draw:frame draw:name="table-frame" draw:layer="layout" '
    'svg:x="1cm" svg:y="5cm" svg:width="8cm" svg:height="3cm">'
    '<table:table table:name="Table1" table:style-name="">'
    '<table:table-column table:default-cell-style-name=""/>'
    '<table:table-row table:default-cell-style-name="">'
    '<table:covered-table-cell table:style-name=""/>'
    '<table:table-cell><text:p>cell</text:p></table:table-cell>'
    '</table:table-row></table:table></draw:frame>'
    '</draw:page></office:presentation></office:body>'
    '</office:document-content>'
).encode()


STYLES = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    f'<office:document-styles {NS} office:version="1.4">'
    '<office:styles>'
    '<text:list-style style:name="List"/>'
    '<style:style style:name="WithList" style:family="paragraph" '
    'style:list-style-name="List"><style:paragraph-properties '
    'fo:margin-left="1cm"/></style:style>'
    '<style:style style:name="NoList" style:family="paragraph" '
    'style:parent-style-name="WithList" style:list-style-name="" '
    'style:master-page-name=""/>'
    '<style:page-layout style:name="Layout"><style:page-layout-properties '
    'style:register-truth-ref-style-name=""/></style:page-layout>'
    '<table:table-template table:name="Template"><table:body '
    'table:paragraph-style-name=""/></table:table-template>'
    '</office:styles>'
    '</office:document-styles>'
).encode()


def repackage() -> None:
    with zipfile.ZipFile(BASE) as source:
        infos = source.infolist()
        payloads = {info.filename: source.read(info.filename) for info in infos}
    with zipfile.ZipFile(TARGET, "w") as output:
        for info in infos:
            copied = copy.copy(info)
            data = {"content.xml": CONTENT, "styles.xml": STYLES}.get(
                info.filename, payloads[info.filename]
            )
            copied.file_size = len(data)
            output.writestr(copied, data, compress_type=info.compress_type)


def main() -> int:
    if hashlib.sha256(BASE.read_bytes()).hexdigest() != BASE_SHA256:
        raise RuntimeError("package base does not match its pinned digest")
    repackage()
    payload = TARGET.read_bytes()
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    lock["fixtures"][TARGET.name] = {
        "bytes": len(payload),
        "set": "presentation-empty-style-reference",
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    lock["revision"] = "2026-09-23.2"
    lock["sets"]["presentation-empty-style-reference"] = {
        "base": {"path": str(BASE), "sha256": BASE_SHA256}
    }
    LOCK.write_text(
        json.dumps(lock, ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
    )
    print(f"{TARGET} {len(payload)} {lock['fixtures'][TARGET.name]['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
