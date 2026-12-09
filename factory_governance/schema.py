"""Minimal declarative schema validator (stdlib only).

Objects are closed: unknown keys are errors. Errors are collected in a
deterministic order (field declaration order) as "path: message" strings.
"""

import re
from typing import Any

SHA40 = r"^[0-9a-f]{40}$"
DIGEST = r"^sha256:[0-9a-f]{64}$"
SHA256_HEX = r"^[0-9a-f]{64}$"
REPO = r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"
LOGIN = r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$"
TIMESTAMP = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"
IDENT = r"^[a-z][a-z0-9-]{0,62}$"


class Schema:
    def check(self, value: Any, path: str, errors: list[str]) -> None:
        raise NotImplementedError


class Str(Schema):
    def __init__(self, pattern: str | None = None, enum: tuple[str, ...] | None = None,
                 min_len: int = 1, max_len: int = 4000):
        self.regex = re.compile(pattern) if pattern else None
        self.enum, self.min_len, self.max_len = enum, min_len, max_len

    def check(self, value, path, errors):
        if not isinstance(value, str):
            errors.append(f"{path}: expected string")
            return
        if self.enum is not None and value not in self.enum:
            errors.append(f"{path}: must be one of {list(self.enum)}")
            return
        if not self.min_len <= len(value) <= self.max_len:
            errors.append(f"{path}: length must be {self.min_len}..{self.max_len}")
        if self.regex and not self.regex.fullmatch(value):
            errors.append(f"{path}: does not match {self.regex.pattern}")
        if value != value.strip():
            errors.append(f"{path}: leading or trailing whitespace")


class Int(Schema):
    def __init__(self, minimum: int | None = None, maximum: int | None = None):
        self.minimum, self.maximum = minimum, maximum

    def check(self, value, path, errors):
        if isinstance(value, bool) or not isinstance(value, int):
            errors.append(f"{path}: expected integer")
            return
        if self.minimum is not None and value < self.minimum:
            errors.append(f"{path}: must be >= {self.minimum}")
        if self.maximum is not None and value > self.maximum:
            errors.append(f"{path}: must be <= {self.maximum}")


class Bool(Schema):
    def check(self, value, path, errors):
        if not isinstance(value, bool):
            errors.append(f"{path}: expected boolean")


class Const(Schema):
    def __init__(self, value: Any):
        self.value = value

    def check(self, value, path, errors):
        if value != self.value or type(value) is not type(self.value):
            errors.append(f"{path}: must be {self.value!r}")


class Nullable(Schema):
    def __init__(self, inner: Schema):
        self.inner = inner

    def check(self, value, path, errors):
        if value is not None:
            self.inner.check(value, path, errors)


class List(Schema):
    def __init__(self, item: Schema, min_items: int = 0, max_items: int = 200,
                 unique: bool = True, unique_key: str | None = None):
        self.item, self.min_items, self.max_items = item, min_items, max_items
        self.unique, self.unique_key = unique, unique_key

    def check(self, value, path, errors):
        if not isinstance(value, list):
            errors.append(f"{path}: expected array")
            return
        if not self.min_items <= len(value) <= self.max_items:
            errors.append(f"{path}: item count must be {self.min_items}..{self.max_items}")
        for i, item in enumerate(value):
            self.item.check(item, f"{path}[{i}]", errors)
        if self.unique_key:
            keys = [v.get(self.unique_key) for v in value if isinstance(v, dict)]
            dupes = sorted({k for k in keys if isinstance(k, str) and keys.count(k) > 1})
            if dupes:
                errors.append(f"{path}: duplicate {self.unique_key} {dupes}")
        elif self.unique:
            seen = [repr(v) for v in value]
            if len(seen) != len(set(seen)):
                errors.append(f"{path}: duplicate items")


class JsonArray(Schema):
    """A literal JSON array of call arguments: null, booleans, integers, strings, arrays and objects.

    Floats are refused: oracle arguments must survive every executor's JSON round trip
    exactly. An empty array is the explicit argument list of a zero-argument call.
    """

    def __init__(self, max_depth: int = 8, max_items: int = 1000, max_string: int = 4096):
        self.max_depth, self.max_items, self.max_string = max_depth, max_items, max_string

    def check(self, value, path, errors):
        if not isinstance(value, list):
            errors.append(f"{path}: expected array")
            return
        count = [0]

        def portable(item, depth):
            count[0] += 1
            if depth > self.max_depth or count[0] > self.max_items:
                return False
            if item is None or isinstance(item, bool):
                return True
            if isinstance(item, int):
                return -(2 ** 53) < item < 2 ** 53
            if isinstance(item, str):
                return len(item) <= self.max_string
            if isinstance(item, list):
                return all(portable(v, depth + 1) for v in item)
            if isinstance(item, dict):
                return all(isinstance(k, str) and len(k) <= 200 and portable(v, depth + 1) for k, v in item.items())
            return False

        if not portable(value, 0):
            errors.append(f"{path}: arguments must be bounded literal JSON without floats")


class Obj(Schema):
    """fields: name -> (schema, required)."""

    def __init__(self, fields: dict[str, tuple[Schema, bool]]):
        self.fields = fields

    def check(self, value, path, errors):
        if not isinstance(value, dict):
            errors.append(f"{path}: expected object")
            return
        for name, (schema, required) in self.fields.items():
            if name in value:
                schema.check(value[name], f"{path}.{name}", errors)
            elif required:
                errors.append(f"{path}.{name}: required")
        for name in sorted(set(value) - set(self.fields)):
            errors.append(f"{path}.{name}: unknown field")


def validate(schema: Schema, value: Any) -> list[str]:
    errors: list[str] = []
    schema.check(value, "$", errors)
    return errors
