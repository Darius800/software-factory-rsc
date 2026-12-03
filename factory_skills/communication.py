"""Communication profiles (normal, compact) with the original as source of truth.

Limits, stated plainly:
- Nothing here understands meaning. Every check is a lexical heuristic. A
  clean result is never proof that the compact text says the same thing.
- The original text is always the authoritative record. A compact text is
  only an optional shorter copy for low-stakes channels.
- When in doubt the original is used. apply_profile() never raises for a
  lossy compact text: it falls back to the original and reports why.

Compact is never used for channels listed in NORMAL_ONLY_CHANNELS, and inside
an allowed channel every "protected" sentence must appear verbatim in the
compact text. A sentence is protected when it carries a negation or a
restriction, an error/risk/uncertainty marker, an operational action, a
security term or a requirement/criterion/evidence identifier.
"""

import hashlib
import json
import re
from collections import Counter

from factory_skills import SkillsError

PROFILES = ("normal", "compact")
COMPACT_CHANNELS = ("agent_message", "status_report", "summary")
NORMAL_ONLY_CHANNELS = (
    "human_message", "question_to_human", "pull_request", "specification", "contract",
    "evidence", "security_finding", "security_decision", "error_report", "risk_report",
    "authorization", "operational_action",
)

_FENCE = re.compile(r"```.*?```", re.S)
_INLINE = re.compile(r"`[^`\n]+`")
_IDENT = re.compile(r"\b(?:REQ|NFR|AC|SEC|RISK|T|F)-[0-9]+\b|\b[A-Z]{2,6}-[0-9]{4}\b")
_NUMBER = re.compile(r"(?<![\w.])[0-9]+(?:\.[0-9]+)?(?!\w|\.[0-9])")
_PATHLIKE = re.compile(r"(?<!\S)[\w.@-]*[/\\][\w./\\@-]+")
_NEGATION = re.compile(
    r"\b(not|never|no|none|nothing|without|cannot|can't|don't|doesn't|isn't|aren't|won't|"
    r"mustn't|shouldn't|nunca|sin|ningun[oa]?|nada|jam[aá]s)\b", re.I)
_RESTRICTION = re.compile(r"\b(only|except|unless|solo|excepto|salvo)\b", re.I)
_MARKERS = re.compile(
    r"\b(error|errors|fail|failed|failure|block|blocked|warning|risk|risks|uncertain|uncertainty|"
    r"unknown|unverified|open question|riesgo|riesgos|incertidumbre|desconocido|fallo)\b", re.I)
_OPERATIONAL = re.compile(
    r"\b(deploy\w*|releas\w*|publish\w*|push\w*|merg\w*|restart\w*|stop\w*|start\w*|shut\w*|delet\w*|"
    r"remov\w*|drop\w*|truncat\w*|migrat\w*|roll\w*|revert\w*|rotat\w*|revok\w*|grant\w*|approv\w*|"
    r"authori[sz]\w*|disabl\w*|enabl\w*|kill\w*|purg\w*|wip\w*|reset\w*|forc\w*|execut\w*|run\w*|"
    r"install\w*|upgrad\w*|downgrad\w*|pay\w*|refund\w*|charg\w*|transfer\w*|desplieg\w*|despleg\w*|"
    r"reinici\w*|borr\w*|elimin\w*|aprob\w*|aprueb\w*|autoriz\w*|revoc\w*|migr\w*|revert\w*|"
    r"publica\w*|ejecut\w*|pag\w*|reembols\w*|transfier\w*|transfer\w*)\b", re.I)
_SECURITY = re.compile(
    r"\b(secur\w*|vulnerab\w*|secret\w*|credential\w*|password\w*|token\w*|permission\w*|"
    r"privilege\w*|auth\w*|inject\w*|exploit\w*|seguridad|vulnerab\w*|secreto\w*|credencial\w*|"
    r"permiso\w*|privilegio\w*)\b", re.I)
_SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")


def profile_for(channel: str, requested: str = "compact") -> str:
    if requested not in PROFILES:
        raise SkillsError("unknown communication profile", [requested])
    if channel in NORMAL_ONLY_CHANNELS:
        return "normal"
    if channel in COMPACT_CHANNELS:
        return requested
    raise SkillsError("unknown communication channel", [channel])


def _is_structured(text: str) -> bool:
    stripped = text.strip()
    if not stripped or stripped[0] not in "[{":
        return False
    try:
        json.loads(stripped)
    except ValueError:
        return False
    return True


def _norm(text: str) -> str:
    return " ".join(text.split())


def protected_sentences(text: str) -> list[str]:
    """Sentences that must never be rewritten (heuristic classification)."""
    out = []
    for sentence in _SENTENCE.split(_FENCE.sub("\n", text)):
        s = sentence.strip()
        if s and any(r.search(s) for r in (_NEGATION, _RESTRICTION, _MARKERS, _OPERATIONAL, _SECURITY, _IDENT)):
            out.append(s)
    return out


def check_preservation(original: str, compact: str) -> list[str]:
    """Heuristic diagnostics: reasons the compact text may have lost or changed payload.

    An empty list means no rule fired. It is not proof of equivalence.
    """
    if _is_structured(original):
        return [] if compact == original else ["structured data changed; it must stay byte-identical"]
    errors = []
    for block in _FENCE.findall(original):
        if block not in compact:
            errors.append(f"code block changed or missing: {block[:40]!r}")
    rest_o, rest_c = _FENCE.sub(" ", original), _FENCE.sub(" ", compact)
    for label, regex in (("inline code", _INLINE), ("identifier", _IDENT), ("number", _NUMBER),
                         ("path", _PATHLIKE)):
        missing = Counter(regex.findall(rest_o)) - Counter(regex.findall(rest_c))
        for item in sorted(missing):
            errors.append(f"{label} missing: {item}")
    for label, regex in (("negation", _NEGATION), ("restriction", _RESTRICTION)):
        if len(regex.findall(rest_c)) < len(regex.findall(rest_o)):
            errors.append(f"{label} words reduced")
    lost = Counter(m.lower() for m in _MARKERS.findall(rest_o)) - Counter(m.lower() for m in _MARKERS.findall(rest_c))
    for item in sorted(lost):
        errors.append(f"error/risk/uncertainty marker missing: {item}")
    flat = _norm(rest_c)
    for sentence in protected_sentences(original):
        if _norm(sentence) not in flat:
            errors.append(f"protected sentence rewritten: {sentence[:60]!r}")
    return errors


def apply_profile(channel: str, original: str, compact: str | None, requested: str = "compact") -> dict:
    """Choose the text to send. The original is the source of truth and the default."""
    record = {"source_sha256": hashlib.sha256(original.encode("utf-8")).hexdigest(),
              "profile": "normal", "text": original, "diagnostics": []}
    if profile_for(channel, requested) == "normal":
        record["diagnostics"] = [f"channel {channel} uses the normal profile"] if compact is not None else []
        return record
    if compact is None:
        return record
    diagnostics = check_preservation(original, compact)
    if diagnostics:
        record["diagnostics"] = diagnostics + ["fell back to the original"]
        return record
    record.update(profile="compact", text=compact)
    return record
