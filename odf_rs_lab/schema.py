"""本專案固定JSON Schema 2020-12子集的fail-closed validator。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass
class SchemaViolation(ValueError):
    """**例外類別不得用 `@dataclass(frozen=True)`。**

    `frozen=True` 產生的 `__setattr__` 拒絕一切賦值，包含 `unittest` 在報告
    失敗時做的 `value.__traceback__ = tb`——結果是**任何**觸發本例外的測試都以
    `FrozenInstanceError: cannot assign to field '__traceback__'` 收場，
    把「請求少了一個欄位」變成一段看不出成因的堆疊。

    直譯器自己在 raise 時是以 C 層設定 `__traceback__` 的，**會繞過**
    `__setattr__`；故「`raise` 後檢查 `e.__traceback__` 不是 None」**驗不到
    這個缺陷**——那條路徑本來就通。要驗必須真的讓 unittest 去報告一個失敗。
    本 repo 為此付過兩次代價：第一次只改 `eq=False`（不影響 `__setattr__`），
    並用上述那個測不到的檢查宣告修好了。
    """

    path: str
    rule: str

    def __str__(self) -> str:
        return f"{self.path}: {self.rule}"


class StrictSchema:
    """只支援資產實際使用的keyword；遇到未知keyword直接拒絕。"""

    # `description` 是**註解**關鍵字，零驗證效果，與 `title` 同類。它在
    # ADR-0069 `K-4` 落地時第一次被用到——該裁決宣稱「walker 的
    # `KNOWN_KEYWORDS` 已含 `description`（本方查證）」，那句對 **Rust** walker
    # 為真、對**本檔**為假：`verify-protocol` 因此在該編輯落地時變紅。
    # 加入 `_ANNOTATIONS`（不是 `_SUPPORTED`）保住 fail-closed 姿態——
    # 驗證關鍵字仍是白名單制，只有註解類放行。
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
    """回報object schema總數與未關閉路徑。"""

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
