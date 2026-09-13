#!/usr/bin/env python3
"""自輸入／輸出的 `styles.xml` **獨立**導出（old(T) → new(T)）對。

不讀工具的自報欄位——判準 4 的量具若取自受測物自己的回報，量到的是它的一致性，
不是它的正確性。鍵為 §2.1 的宣告站點：(part, QName, style:family, 文件序)。
用法：derive_pairs.py <in.odt> <out.odt>
"""
import json, sys, zipfile
import xml.etree.ElementTree as ET

OFFICE = "{urn:oasis:names:tc:opendocument:xmlns:office:1.0}"
STYLE = "{urn:oasis:names:tc:opendocument:xmlns:style:1.0}"


def declarations(odt: str):
    """`office:styles` 直下的具名宣告，依文件序，鍵為 (QName, family, 序)。"""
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
