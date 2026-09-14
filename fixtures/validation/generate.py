#!/usr/bin/env python3
"""Generate the three-version validation matrix and single-mutation cases from a fixed minimal LibreOffice ODF 1.4 document."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import zipfile
from dataclasses import dataclass
from pathlib import Path

CORPUS_REVISION = "2026-08-04.1"
BASE_CORPUS_REVISION = "2026-08-03.4"
BASE_LOCK_SHA256 = "60fc2bd307922f345741454e4f27c45261a4bbb43cd2c1730840b2761aebc61f"
PROJECT_LICENSE = "MIT OR Apache-2.0"
VERSIONS = ("1.2", "1.3", "1.4")
STANDARD_XML = (
    "content.xml",
    "styles.xml",
    "meta.xml",
    "settings.xml",
    "META-INF/manifest.xml",
)


@dataclass(frozen=True)
class Family:
    code: str
    extension: str
    media_type: str
    source: str
    source_sha256: str


FAMILIES = (
    Family(
        "ODT",
        "odt",
        "application/vnd.oasis.opendocument.text",
        "fixtures/corpus/CORPUS-ODT-MIN.odt",
        "7ceb962a88103fac95e9ab2b24ce65016c332c59d802ce67ada6dcbdccb244fa",
    ),
    Family(
        "ODS",
        "ods",
        "application/vnd.oasis.opendocument.spreadsheet",
        "fixtures/corpus/CORPUS-ODS-MIN.ods",
        "194d2186b0371137470d238ab7bdd5f59c67aaebfafe6b41ccb7e1f1391ceb05",
    ),
    Family(
        "ODP",
        "odp",
        "application/vnd.oasis.opendocument.presentation",
        "fixtures/corpus/CORPUS-ODP-MIN.odp",
        "546ae1e0634181586b15f1f5583e2da9a691056fb727ddfa6e44a0508b44fe36",
    ),
)

MUTATIONS = (
    ("CONTENT-UNKNOWN-ELEMENT", "content.xml"),
    ("STYLES-UNKNOWN-ELEMENT", "styles.xml"),
    ("MANIFEST-MISSING-MEDIA-TYPE", "META-INF/manifest.xml"),
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require_hash(path: Path, expected: str) -> bytes:
    data = path.read_bytes()
    actual = sha256(data)
    if actual != expected:
        raise SystemExit(f"Fixed input hash mismatch: {path.name}: {actual}")
    return data


def replace_once(data: bytes, old: bytes, new: bytes, label: str) -> bytes:
    count = data.count(old)
    if count != 1:
        raise SystemExit(f"{label}: expected exactly one target, got {count}")
    return data.replace(old, new, 1)


def versioned_entries(source: Path, version: str) -> list[tuple[str, bytes, int]]:
    output: list[tuple[str, bytes, int]] = []
    with zipfile.ZipFile(source) as archive:
        if archive.namelist()[0] != "mimetype":
            raise SystemExit(f"{source.name}: mimetype is not the first entry")
        for info in archive.infolist():
            data = archive.read(info.filename)
            if info.filename in STANDARD_XML:
                if info.filename == "META-INF/manifest.xml":
                    data = data.replace(b'manifest:version="1.4"', f'manifest:version="{version}"'.encode())
                else:
                    data = replace_once(
                        data,
                        b'office:version="1.4"',
                        f'office:version="{version}"'.encode(),
                        f"{source.name}:{info.filename}",
                    )
                if version == "1.2" and info.filename == "styles.xml":
                    data = normalize_odf_12_styles(data)
            output.append((info.filename, data, info.compress_type))
    manifest = dict((name, data) for name, data, _ in output)["META-INF/manifest.xml"]
    if manifest.count(f'manifest:version="{version}"'.encode()) != 2:
        raise SystemExit(f"{source.name}: manifest version replacement count is not 2")
    return output


def normalize_odf_12_styles(data: bytes) -> bytes:
    """Removes only the newer style constructs in the fixed baseline that Jing located and that the ODF 1.2 schema disallows."""
    data = re.sub(rb'\s+style:contextual-spacing="false"', b"", data)
    data = re.sub(rb'\s+number:min-decimal-places="[0-9]+"', b"", data)
    data = re.sub(rb'<style:(?:header|footer)-first\b[^>]*/>', b"", data)
    return data


def mutate(entries: list[tuple[str, bytes, int]], mutation: str) -> list[tuple[str, bytes, int]]:
    output = []
    changed = 0
    for name, data, compression in entries:
        original = data
        if mutation == "CONTENT-UNKNOWN-ELEMENT" and name == "content.xml":
            data = replace_once(
                data,
                b"</office:body>",
                b"<office:bogus/></office:body>",
                mutation,
            )
        elif mutation == "STYLES-UNKNOWN-ELEMENT" and name == "styles.xml":
            data = replace_once(
                data,
                b"</office:document-styles>",
                b"<office:bogus/></office:document-styles>",
                mutation,
            )
        elif mutation == "MANIFEST-MISSING-MEDIA-TYPE" and name == "META-INF/manifest.xml":
            pattern = re.compile(
                rb'(<manifest:file-entry\b[^>]*manifest:full-path="content\.xml"[^>]*?)\s+manifest:media-type="text/xml"([^>]*/>)'
            )
            data, count = pattern.subn(rb"\1\2", data, count=1)
            if count != 1:
                raise SystemExit(f"{mutation}: expected exactly one target, got {count}")
        if data != original:
            changed += 1
        output.append((name, data, compression))
    if changed != 1:
        raise SystemExit(f"{mutation}: expected exactly one changed stream, got {changed}")
    return output


def write_package(path: Path, entries: list[tuple[str, bytes, int]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", allowZip64=True) as archive:
        for index, (name, data, compression) in enumerate(entries):
            if index == 0 and (name != "mimetype" or compression != zipfile.ZIP_STORED):
                raise SystemExit("mimetype must be first and stored")
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (0o40755 if name.endswith("/") else 0o100644) << 16
            info.compress_type = compression
            archive.writestr(info, data, compress_type=compression, compresslevel=6)


def entry_inventory(path: Path) -> list[dict[str, object]]:
    rows = []
    with zipfile.ZipFile(path) as archive:
        for order, info in enumerate(archive.infolist()):
            data = archive.read(info.filename)
            rows.append(
                {
                    "order": order,
                    "name": info.filename,
                    "compressionMethod": info.compress_type,
                    "bytes": len(data),
                    "crc32": f"{info.CRC:08x}",
                    "sha256": sha256(data),
                }
            )
    return rows


def artifact_record(root: Path, path: Path, case_id: str, family: Family, version: str) -> dict[str, object]:
    data = path.read_bytes()
    return {
        "id": case_id,
        "path": f"fixtures/validation/{path.relative_to(root).as_posix()}",
        "odfVersion": version,
        "family": family.code,
        "mimeType": family.media_type,
        "bytes": len(data),
        "sha256": sha256(data),
        "entries": entry_inventory(path),
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--generated-at", required=True)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    repo = args.repo.resolve()
    output = args.output_root.resolve()
    if output.exists():
        raise SystemExit("output-root already exists; refusing to overwrite")
    (output / "corpus").mkdir(parents=True)
    (output / "mutations").mkdir(parents=True)

    cases = []
    mutations = []
    for family in FAMILIES:
        source = repo / family.source
        require_hash(source, family.source_sha256)
        for version in VERSIONS:
            entries = versioned_entries(source, version)
            case_id = f"VALIDATION-{family.code}-{version}"
            path = output / "corpus" / f"{case_id}.{family.extension}"
            write_package(path, entries)
            cases.append(artifact_record(output, path, case_id, family, version))
            for mutation, part in MUTATIONS:
                mutation_id = f"{case_id}-{mutation}"
                mutation_path = output / "mutations" / f"{mutation_id}.{family.extension}"
                write_package(mutation_path, mutate(entries, mutation))
                row = artifact_record(output, mutation_path, mutation_id, family, version)
                row.update(
                    {
                        "baseCaseId": case_id,
                        "mutation": mutation,
                        "changedPart": part,
                        "expectedSchemaVerdict": "INVALID",
                    }
                )
                mutations.append(row)

    lock = {
        "schemaVersion": 1,
        "corpusRevision": CORPUS_REVISION,
        "generatedAt": args.generated_at,
        "generatedBy": "fixtures/validation/generate.py",
        "license": PROJECT_LICENSE,
        "provenance": {
            "baseCorpusRevision": BASE_CORPUS_REVISION,
            "baseCorpusLockSha256": BASE_LOCK_SHA256,
            "method": "A fixed minimal LibreOffice 1.4 document, with the standard root version declaration replaced; for 1.2, precisely remove the newer style constructs (`style:contextual-spacing`, `number:min-decimal-places`, empty `style:header-first`/`style:footer-first`); repackage with fixed ZIP metadata.",
            "baseCases": [
                {"family": family.code, "path": family.source, "sha256": family.source_sha256}
                for family in FAMILIES
            ],
        },
        "expected": {
            "positivePackages": 9,
            "singleSchemaMutations": 27,
            "standardParts": list(STANDARD_XML),
        },
        "cases": cases,
        "mutations": mutations,
    }
    (output / "corpus-lock.json").write_text(
        json.dumps(lock, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    shutil.copy2(repo / "fixtures/validation/README.md", output / "README.md")


if __name__ == "__main__":
    main()
