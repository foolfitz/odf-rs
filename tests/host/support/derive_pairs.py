#!/usr/bin/env python3
"""Independently derive (old(T) -> new(T)) rename pairs from the input/output `styles.xml`.

Does not read the tool's self-reported fields — if this instrument were taken
from the thing under test's own report, it would measure the tool's
self-consistency, not its correctness. The key is the declaration site:
(part, QName, style:family, document order).
Usage: derive_pairs.py <in.odt> <out.odt>
"""
import json, sys, zipfile
import xml.etree.ElementTree as ET

OFFICE = "{urn:oasis:names:tc:opendocument:xmlns:office:1.0}"
STYLE = "{urn:oasis:names:tc:opendocument:xmlns:style:1.0}"


def declarations(odt: str):
    """Named declarations directly under `office:styles`, in document order, keyed by (QName, family, order)."""
    with zipfile.ZipFile(odt) as z:
        root = ET.fromstring(z.read("styles.xml"))
    holder = root.find(OFFICE + "styles")
    out = []
    if holder is None:
        return out
    for order, child in enumerate(holder):
        name = child.get(STYLE + "name")
        if name is None:
            continue
        out.append({
            "qname": child.tag,
            "family": child.get(STYLE + "family"),
            "order": order,
            "name": name,
            "displayName": child.get(STYLE + "display-name"),
        })
    return out


def main() -> int:
    a, b = declarations(sys.argv[1]), declarations(sys.argv[2])
    if len(a) != len(b):
        print(json.dumps({"error": "declaration count differs",
                          "in": len(a), "out": len(b)}))
        return 1
    pairs, kept = [], 0
    for x, y in zip(a, b):
        if (x["qname"], x["family"], x["order"]) != (y["qname"], y["family"], y["order"]):
            print(json.dumps({"error": "declaration site key differs", "order": x["order"]}))
            return 1
        if x["name"] != y["name"]:
            pairs.append({"qname": x["qname"], "family": x["family"], "order": x["order"],
                          "old": x["name"], "new": y["name"],
                          "displayNameBefore": x["displayName"],
                          "displayNameAfter": y["displayName"]})
        else:
            kept += 1
    print(json.dumps({"pairs": pairs, "renamed": len(pairs), "unchanged": kept},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
