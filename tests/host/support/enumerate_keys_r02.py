#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Corrected key enumerator for ADR-0067 §2.9 (`R02`).

Supersedes `probes/2026-08-23-adr-0067-classification/enumerate_keys.py`, which is
sealed and NOT edited (ADR-0071 §2.2: an indexed file is not overwritten; a correction
goes to a new file).  See `correction.md` beside this script.

Two defects, both found by the adjudicator and neither by the author
(`2026-08-23-fable-verdict-adr-0067-classification.md` §2):

  * `C-12` -- `errorResponse.result` was collapsed to a single key on a §3.4
    justification that is sound for `successResponse` and FALSE for `errorResponse`:
    `validate_source_for_apply()` attaches a full `validateResult` on the apply
    rejection path, so `.result.kind` and `.result.validation.*` are apply-boundary
    observables.  13 reachable keys were missing; the true total is 234, not 222.
  * `C-11` -- the docstring claimed a `oneOf`/`anyOf` branch is the only way a schema
    can make a field's presence outcome-dependent.  False: a property absent from its
    object's `required` has outcome-dependent runtime presence that the branch axis
    cannot see.  Each such property now gets a `PRESENCE` row.

It also implements `C-10`: the closure premise is asserted here rather than inherited
from `verify-protocol`, which had been red for 287 consecutive commits.

usage: enumerate_keys_r02.py schemas/protocol/v1/response.schema.json
"""
import collections
import hashlib
import json
import sys

RESULT_KINDS = (
    "repairPlanResult",
    "repairCommitResult",
    "applyPlanResult",
    "applyCommitResult",
)
ENVELOPE_KINDS = ("successResponse", "errorResponse")
# Combinators this walker understands.  Anything else must redden rather than be
# silently traversed as if it were absent (`C-10`).
KNOWN_KEYWORDS = {
    "$schema", "$id", "title", "description", "$defs", "$ref",
    "type", "const", "enum", "properties", "required", "additionalProperties",
    # `uniqueItems` 是**值域約束**，不增不減任何 path（同 `minItems`／`maxItems`）。
    # 它在 `$defs.capabilities` 內已存在，而本枚舉器走不到那裡，所以缺席一直沒有
    # 後果——這是 `adr-0067-rev4-review.md` `A1` 在 Python 側的鏡像。由
    # `凍結資產用到的關鍵字三份白名單都認得` 這一根在其首次執行時查出。
    "items", "minItems", "maxItems", "uniqueItems", "minLength", "maxLength", "pattern",
    "minimum", "maximum", "oneOf", "anyOf", "format",
}


class SchemaViolation(SystemExit):
    pass


def branch_label(branch):
    if isinstance(branch, dict) and "$ref" in branch:
        return branch["$ref"].split("/")[-1]
    parts = []
    for name in sorted(branch.get("required", [])):
        prop = branch.get("properties", {}).get(name, {})
        if "const" in prop:
            parts.append(f"{name}={json.dumps(prop['const'], ensure_ascii=False)}")
        elif "enum" in prop:
            values = "|".join(json.dumps(v, ensure_ascii=False) for v in prop["enum"])
            parts.append(f"{name}={values}")
    if parts:
        return ",".join(parts)
    if branch.get("required"):
        return "required=[" + ",".join(sorted(branch["required"])) + "]"
    return f"<{branch.get('type', '?')}>"


def branch_labels(branches, where):
    labels = [branch_label(b) for b in branches]
    duplicated = [l for l, n in collections.Counter(labels).items() if n > 1]
    if duplicated:
        raise SchemaViolation(
            f"branch label collision at {where}: {duplicated} -- labels must be 1:1 "
            f"with branches, otherwise distinct outcomes merge into one key"
        )
    return labels


def audit_node(node, where):
    """`C-10`: closure and combinator assertions, made here, inherited from nothing."""
    unknown = sorted(set(node) - KNOWN_KEYWORDS)
    if unknown:
        raise SchemaViolation(f"unknown schema keyword(s) at {where}: {unknown}")
    if "$ref" in node and not node["$ref"].startswith("#/$defs/"):
        raise SchemaViolation(f"external $ref at {where}: {node['$ref']}")
    if node.get("type") == "object" or "properties" in node:
        if node.get("additionalProperties") is not False:
            raise SchemaViolation(
                f"object at {where} is not closed: additionalProperties="
                f"{node.get('additionalProperties')!r}"
            )


# `C-24`: the cardinality keywords an ancestor array node contributes to every row
# beneath it.  A container node has no row of its own, so without this fold a change to
# `.operations`'s `maxItems` moves nothing -- which is the first construction in
# `constraint_drift_probe.py`, and the reason a naive leaf-only fragment is wrong.
CARDINALITY = ("minItems", "maxItems", "uniqueItems")


def canonical(value):
    """Deterministic normalisation.  Must match `canonical_json` in `surface.rs`."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def constraint_sha256(payload):
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


def ref_siblings(node):
    """`$ref` 節點上的兄弟鍵。JSON Schema 2020-12 下它們與被引 schema 取合取，故依
    `C-24` 的「`$ref` 全數解析後的 subschema 全樹」入片段。舊版在看到 `$ref` 的瞬間
    離開節點，兄弟鍵一個都不進——面內欄位的值域可被收緊而全綠
    （`adr-0067-rev6-review.md` 的 `A1`）。"""
    return {k: v for k, v in node.items() if k != "$ref"}


def resolve_refs(node, defs, seen=frozenset()):
    """`C-24`: fully resolve `$ref` before fingerprinting.  Mirrors `resolve_refs` in
    `crates/odf-tool/src/surface.rs`; the two must agree byte for byte or the walker's
    comparison test reddens.

    The `successResponse.result` fold used to hand the fingerprint an UNRESOLVED
    `{"oneOf":[{"$ref": ...}]}`, so `inspectResult`/`projectResult` and their private
    definitions entered no row's fragment at all -- and the schema's only `description`,
    the ADR-0069 `K-4` semantic carrier that `C-24` names explicitly, could be inverted
    with the whole suite green (`adr-0067-rev5-review.md`'s `A1`).
    """
    if isinstance(node, dict):
        if "$ref" in node:
            name = node["$ref"].split("/")[-1]
            siblings = ref_siblings(node)
            if name in seen:
                # Not silently dropped: a discarded cycle is indistinguishable from an
                # absent one in the fingerprint.
                return {"$refUnresolved": name, "$refSiblings": siblings}
            resolved = resolve_refs(defs[name], defs, seen | {name})
            if not siblings:
                return resolved
            return {"$refResolved": resolved,
                    "$refSiblings": {k: resolve_refs(v, defs, seen)
                                     for k, v in siblings.items()}}
        return {k: resolve_refs(v, defs, seen) for k, v in node.items()}
    if isinstance(node, list):
        return [resolve_refs(v, defs, seen) for v in node]
    return node


def value_fingerprint(node, ancestors, siblings=()):
    """`C-24`: the resolved subschema, every ancestor array's cardinality, and every
    `$ref` sibling collected on the way down (`adr-0067-rev6-review.md` `A1`)."""
    return constraint_sha256({"ancestorArrays": ancestors, "fragment": node,
                              "refSiblings": list(siblings)})


def presence_fingerprint(parent, name):
    """`C-24`: a `PRESENCE` row is governed by its parent's `required` set and the name."""
    return constraint_sha256(
        {"property": name, "required": sorted(parent.get("required", []))})


def walk(node, path, variant, seen, defs, rows, presence, ancestors=(), siblings=()):
    while isinstance(node, dict) and "$ref" in node:
        audit_node(node, path or ".")
        name = node["$ref"].split("/")[-1]
        carried = ref_siblings(node)
        if carried:
            siblings = tuple(siblings) + (carried,)
        if name in seen:
            rows.append((path + "[RECURSIVE]", tuple(variant),
                         value_fingerprint(node, list(ancestors), siblings)))
            return
        seen = seen | {name}
        node = defs[name]
    if not isinstance(node, dict):
        return
    audit_node(node, path or ".")
    for keyword in ("oneOf", "anyOf"):
        if keyword in node:
            branches = node[keyword]
            for branch, label in zip(branches, branch_labels(branches, path or ".")):
                walk(branch, path, variant + [f"{path or '.'}={label}"], seen, defs,
                     rows, presence, ancestors, siblings)
            return
    if "items" in node:
        carried = list(ancestors) + [
            {k: node[k] for k in CARDINALITY if k in node}]
        walk(node["items"], path + "[]", variant, seen, defs, rows, presence, carried,
             siblings)
        return
    if "properties" in node:
        required = set(node.get("required", []))
        for name in sorted(node["properties"]):
            child = f"{path}.{name}"
            if name not in required:
                # `C-11`: presence is itself an outcome-dependent boundary observable.
                presence.append((child, tuple(variant), presence_fingerprint(node, name)))
            walk(node["properties"][name], child, variant, seen, defs, rows, presence,
                 ancestors, siblings)
        return
    rows.append((path, tuple(variant),
                 value_fingerprint(node, list(ancestors), siblings)))


def enumerate_keys(document):
    defs = document["$defs"]
    out = []
    for kind in RESULT_KINDS:
        rows, presence = [], []
        walk({"$ref": f"#/$defs/{kind}"}, "", [], set(), defs, rows, presence)
        for path, variant, fingerprint in rows:
            out.append((kind, path, " & ".join(variant) if variant else "*", fingerprint))
        for path, variant, fingerprint in presence:
            out.append((kind, path, "PRESENCE" if not variant
                        else "PRESENCE & " + " & ".join(variant), fingerprint))
    for kind in ENVELOPE_KINDS:
        node = defs[kind]
        audit_node(node, kind)
        required = set(node.get("required", []))
        for name in sorted(node["properties"]):
            path = f".{name}"
            if name not in required:
                out.append((kind, path, "PRESENCE", presence_fingerprint(node, name)))
            if name == "result":
                if kind == "successResponse":
                    # `C-12`: sound on the success side -- the four in-surface result
                    # kinds are enumerated separately and the three unversioned ones
                    # are outside this判準 by ADR-0067 §3.4, and a success result of
                    # kind X occurs only under action X.
                    out.append((kind, ".result", "*",
                                value_fingerprint(
                                    resolve_refs(node["properties"][name], defs,
                                                 frozenset({kind})), [])))
                    continue
                # `C-12`: NOT sound on the error side.  §3.4's exclusion reaches the
                # three read-only actions' own contract surface, not the same-shaped
                # payload that an apply rejection attaches.
            rows, presence = [], []
            walk(node["properties"][name], path, [], {kind}, defs, rows, presence)
            for p, variant, fingerprint in rows:
                out.append((kind, p, " & ".join(variant) if variant else "*", fingerprint))
            for p, variant, fingerprint in presence:
                out.append((kind, p, "PRESENCE" if not variant
                            else "PRESENCE & " + " & ".join(variant), fingerprint))
    duplicated = [r for r, n in collections.Counter(out).items() if n > 1]
    if duplicated:
        raise SchemaViolation(f"duplicate keys from distinct traversals: {duplicated}")
    return sorted(out)


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    document = json.loads(open(sys.argv[1], encoding="utf-8").read())
    rows = enumerate_keys(document)
    per_kind = collections.Counter(kind for kind, _, _, _ in rows)
    presence = sum(1 for _, _, v, _ in rows if v.startswith("PRESENCE"))
    print(f"TOTAL {len(rows)}  (value rows {len(rows) - presence}, "
          f"PRESENCE rows {presence})", file=sys.stderr)
    for kind, count in sorted(per_kind.items()):
        print(f"  {kind}: {count}", file=sys.stderr)
    for kind, path, variant, fingerprint in rows:
        print(f"{kind}\t{path}\t{variant}\t{fingerprint}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
