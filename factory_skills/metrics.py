"""Size measurement now, token accounting later.

No tokenizer is available offline, so sizes are UTF-8 bytes and Unicode
characters, labelled as such. They are never reported as tokens. Token fields
in factory.usage/v1 are accepted only as values reported by a provider.
No savings percentage is computed here: that needs a real benchmark.
"""

from typing import Any

from factory_governance.schema import DIGEST, IDENT, Const, Int, Nullable, Obj, Str, validate
from factory_skills import SkillsError

USAGE_SCHEMA_VERSION = "factory.usage/v1"

_TOKENS = Nullable(Int(0, 100_000_000))

USAGE_SCHEMA = Obj({
    "schema_version": (Const(USAGE_SCHEMA_VERSION), True),
    "selection_digest": (Str(pattern=DIGEST), True),
    "provider": (Str(pattern=IDENT), True),
    "model": (Str(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$"), True),
    "token_source": (Const("provider_reported"), True),
    "input_tokens": (_TOKENS, True),
    "output_tokens": (_TOKENS, True),
    "cache_read_input_tokens": (_TOKENS, True),
    "cache_creation_input_tokens": (_TOKENS, True),
    "tool_calls": (_TOKENS, True),
    "skills_context": (Obj({
        "unit": (Const("utf8_bytes"), True),
        "value": (Int(0, 100_000_000), True),
    }), True),
})


def measure_text(text: str | bytes) -> dict[str, Any]:
    data = text.encode("utf-8") if isinstance(text, str) else text
    return {
        "utf8_bytes": len(data),
        "unicode_chars": len(data.decode("utf-8")),
        "unit_note": "size only; not tokens",
    }


def validate_usage(record: dict[str, Any]) -> dict[str, Any]:
    errors = validate(USAGE_SCHEMA, record)
    if errors:
        raise SkillsError("usage record invalid", errors)
    return record
