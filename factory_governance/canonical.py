"""Strict JSON loading and deterministic serialization.

Canonical form (documented contract, used for every digest):
- UTF-8, no BOM.
- Objects: keys sorted by Unicode code point, no duplicate keys.
- Separators "," and ":" with no whitespace.
- Non-ASCII characters emitted literally (ensure_ascii=False).
- Numbers: integers only. Floats, NaN and Infinity are rejected, which
  removes number-formatting ambiguity.
- Digest: "sha256:" + lowercase hex of SHA-256 over the canonical bytes.
"""

import hashlib
import json
from typing import Any

from factory_governance import GovernanceError

DIGEST_PREFIX = "sha256:"


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise GovernanceError("duplicate JSON key", [repr(key)])
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise GovernanceError("non-finite JSON number", [name])


def _reject_float(text: str) -> Any:
    raise GovernanceError("floating point numbers are not allowed", [text])


def load_strict(data: bytes | str) -> Any:
    """Parse JSON, rejecting duplicate keys, floats, NaN/Infinity and BOM."""
    if isinstance(data, bytes):
        if data.startswith(b"\xef\xbb\xbf"):
            raise GovernanceError("BOM not allowed")
        try:
            data = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GovernanceError("invalid UTF-8") from exc
    try:
        return json.loads(
            data,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
            parse_float=_reject_float,
        )
    except json.JSONDecodeError as exc:
        raise GovernanceError("invalid JSON", [str(exc)]) from exc


def _check_canonicalizable(value: Any, path: str = "$") -> None:
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return
    if isinstance(value, float):
        raise GovernanceError("floating point numbers are not allowed", [path])
    if isinstance(value, list):
        for i, item in enumerate(value):
            _check_canonicalizable(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise GovernanceError("object keys must be strings", [path])
            _check_canonicalizable(item, f"{path}.{key}")
        return
    raise GovernanceError("unsupported JSON type", [f"{path}: {type(value).__name__}"])


def canonical_bytes(value: Any) -> bytes:
    _check_canonicalizable(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def digest(value: Any) -> str:
    return DIGEST_PREFIX + hashlib.sha256(canonical_bytes(value)).hexdigest()
