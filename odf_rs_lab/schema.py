"""This project's fail-closed validator for a fixed subset of JSON Schema 2020-12."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass
class SchemaViolation(ValueError):
    """**The exception class must not use `@dataclass(frozen=True)`.**

    The `__setattr__` that `frozen=True` generates refuses every assignment,
    including the `value.__traceback__ = tb` that `unittest` performs when
    reporting a failure — so **any** test that triggers this exception ends
    in `FrozenInstanceError: cannot assign to field '__traceback__'`, turning
    "the request is missing a field" into a stack trace with no visible
    cause.

    The interpreter itself sets `__traceback__` at the C layer when raising,
    which **bypasses** `__setattr__`; so checking that `e.__traceback__` is
    not None after a `raise` **does not catch this defect** — that path
    already works. Catching it requires actually letting unittest report a
    failure. This repo has paid for this twice: the first time, only
    `eq=False` was changed (which does not affect `__setattr__`), and the fix
    was declared done using that very check that cannot catch it.
    """

    path: str
    rule: str

    def __str__(self) -> str:
        return f"{self.path}: {self.rule}"


class StrictSchema:
    """Supports only the keywords the fixed assets actually use; an unknown keyword is rejected outright."""

    # `description` is an **annotation** keyword with zero validation
    # effect, in the same class as `title`. It was first used when a
    # change landed that claimed the walker's `KNOWN_KEYWORDS` already
    # included `description` (self-verified by the drafting side), which
    # was true for the **Rust** walker but false for **this file**: the
    # protocol verifier therefore turned red when that edit landed. Adding
    # `_ANNOTATIONS` (not `_SUPPORTED`) preserves the fail-closed stance —
    # validated keywords are still allow-listed, only the annotation class
    # is let through.
    _ANNOTATIONS = {"$schema", "$id", "title", "description"}
    _SUPPORTED = {
        "$ref",
        "$defs",
        "type",
        "properties",
        "required",
        "additionalProperties",
        "items",
        "minItems",
        "maxItems",
        "uniqueItems",
        "minLength",
        "maxLength",
        "pattern",
        "minimum",
        "maximum",
        "enum",
        "const",
        "oneOf",
    }

    def __init__(self, document: dict[str, Any]) -> None:
        self._document = document
        self._audit_keywords(document, "$")

    def validate(self, value: Any) -> None:
        self._validate(self._document, value, "$")

    def _audit_keywords(self, value: Any, path: str) -> None:
        if isinstance(value, dict):
            is_schema = any(
                key in value
                for key in ("type", "$ref", "oneOf", "properties", "enum", "const", "$defs")
            )
            if is_schema:
                for key in value:
                    if key not in self._SUPPORTED and key not in self._ANNOTATIONS:
                        raise SchemaViolation(path, f"unsupported schema keyword {key}")
            for key, child in value.items():
                if key in {"properties", "$defs"} and isinstance(child, dict):
                    for name, nested_schema in child.items():
                        self._audit_keywords(nested_schema, f"{path}/{key}/{name}")
                else:
                    self._audit_keywords(child, f"{path}/{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                self._audit_keywords(child, f"{path}/{index}")

    def _validate(self, schema: dict[str, Any], value: Any, path: str) -> None:
        if "$ref" in schema:
            target = self._resolve(schema["$ref"])
            self._validate(target, value, path)
            return

        if "oneOf" in schema:
            matches = 0
            for candidate in schema["oneOf"]:
                try:
                    self._validate(candidate, value, path)
                except SchemaViolation:
                    continue
                matches += 1
            if matches != 1:
                raise SchemaViolation(path, f"oneOf matched {matches} branches")

        if "const" in schema and value != schema["const"]:
            raise SchemaViolation(path, "const mismatch")
        if "enum" in schema and value not in schema["enum"]:
            raise SchemaViolation(path, "enum mismatch")

        expected_type = schema.get("type")
        if expected_type is not None and not self._type_matches(expected_type, value):
            raise SchemaViolation(path, "type mismatch")

        if isinstance(value, dict):
            properties = schema.get("properties", {})
            for name in schema.get("required", []):
                if name not in value:
                    raise SchemaViolation(path, f"missing required property {name}")
            if schema.get("additionalProperties") is False:
                unknown = sorted(set(value) - set(properties))
                if unknown:
                    raise SchemaViolation(path, f"unknown property {unknown[0]}")
            for name, child in value.items():
                if name in properties:
                    self._validate(properties[name], child, f"{path}/{name}")

        if isinstance(value, list):
            if len(value) < schema.get("minItems", 0):
                raise SchemaViolation(path, "minItems")
            if len(value) > schema.get("maxItems", len(value)):
                raise SchemaViolation(path, "maxItems")
            if schema.get("uniqueItems") and len({_freeze(item) for item in value}) != len(value):
                raise SchemaViolation(path, "uniqueItems")
            item_schema = schema.get("items")
            if item_schema is not None:
                for index, item in enumerate(value):
                    self._validate(item_schema, item, f"{path}/{index}")

        if isinstance(value, str):
            if len(value) < schema.get("minLength", 0):
                raise SchemaViolation(path, "minLength")
            if len(value) > schema.get("maxLength", len(value)):
                raise SchemaViolation(path, "maxLength")
            pattern = schema.get("pattern")
            if pattern is not None and re.search(pattern, value) is None:
                raise SchemaViolation(path, "pattern")

        if _is_integer(value):
            if value < schema.get("minimum", value):
                raise SchemaViolation(path, "minimum")
            if value > schema.get("maximum", value):
                raise SchemaViolation(path, "maximum")

    def _resolve(self, reference: str) -> dict[str, Any]:
        if not reference.startswith("#/"):
            raise SchemaViolation("$", "external reference forbidden")
        value: Any = self._document
        for raw in reference[2:].split("/"):
            key = raw.replace("~1", "/").replace("~0", "~")
            if not isinstance(value, dict) or key not in value:
                raise SchemaViolation("$", "unresolved reference")
            value = value[key]
        if not isinstance(value, dict):
            raise SchemaViolation("$", "reference target is not a schema")
        return value

    @staticmethod
    def _type_matches(expected: str | list[str], value: Any) -> bool:
        allowed = [expected] if isinstance(expected, str) else expected
        return any(
            {
                "object": isinstance(value, dict),
                "array": isinstance(value, list),
                "string": isinstance(value, str),
                "integer": _is_integer(value),
                "number": _is_number(value),
                "boolean": isinstance(value, bool),
                "null": value is None,
            }.get(kind, False)
            for kind in allowed
        )


def audit_closed_objects(document: dict[str, Any]) -> tuple[int, list[str]]:
    """Report the total count of object schemas and any that are not closed."""

    total = 0
    failures: list[str] = []

    def visit(value: Any, path: str) -> None:
        nonlocal total
        if isinstance(value, dict):
            if value.get("type") == "object" or "properties" in value:
                total += 1
                if value.get("additionalProperties") is not False:
                    failures.append(path)
            for key, child in value.items():
                visit(child, f"{path}/{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                visit(child, f"{path}/{index}")

    visit(document, "$")
    return total, failures


def _is_integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return (isinstance(value, int) or isinstance(value, float)) and not isinstance(value, bool)


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return tuple((key, _freeze(child)) for key, child in sorted(value.items()))
    if isinstance(value, list):
        return tuple(_freeze(child) for child in value)
    return value
