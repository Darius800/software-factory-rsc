"""Local-only helpers behind the find-skills and grill-me skills.

find_local() searches the loaded, approved catalog. It has no network path and
no install path. ambiguity_questions() lists questions for a human; it never
answers them and never approves anything.
"""

import re
from typing import Any

from factory_skills.registry import Registry

_WORD = re.compile(r"[a-z0-9]+")
_VAGUE = re.compile(
    r"\b(fast|quick(ly)?|appropriate|reasonable|robust|user-friendly|as needed|some|several|"
    r"adequate|flexible|efficient|simple|easy|etc|r[aá]pido|adecuad[oa]|razonable|varios|"
    r"algun[oa]s|flexible|eficiente|sencill[oa]|f[aá]cil)\b", re.I)
_HAS_NUMBER = re.compile(r"[0-9]")


def find_local(registry: Registry, query: str, role: str | None = None,
               phase: str | None = None) -> list[dict[str, Any]]:
    terms = set(_WORD.findall(query.lower()))
    hits = []
    for sid in sorted(registry.skills):
        e = registry.skills[sid].entry
        if e["approval"]["state"] != "approved":
            continue
        if (role and role not in e["roles"]) or (phase and phase not in e["phases"]):
            continue
        words = set(_WORD.findall(f"{sid} {e['description']}".lower()))
        score = len(terms & words)
        if score:
            hits.append({"id": sid, "version": e["version"], "roles": list(e["roles"]),
                         "phases": list(e["phases"]), "description": e["description"], "score": score})
    return sorted(hits, key=lambda h: (-h["score"], h["id"]))


def ambiguity_questions(spec: dict[str, Any]) -> dict[str, Any]:
    """Questions a human must answer before approval. Works on a draft that may not validate."""
    questions = []
    reqs = spec.get("requirements") or {}
    items = list(reqs.get("functional") or []) + list(reqs.get("non_functional") or [])
    acs = spec.get("acceptance_criteria") or []
    covered = {ac.get("requirement") for ac in acs if isinstance(ac, dict)}
    for r in items:
        if not isinstance(r, dict):
            continue
        rid, text = r.get("id", "?"), str(r.get("text", ""))
        if rid not in covered:
            questions.append(f"{rid}: which observable result proves this requirement? No acceptance criterion.")
        for word in sorted({m.group(0).lower() for m in _VAGUE.finditer(text)}):
            questions.append(f"{rid}: what exactly does '{word}' mean? Give a measurable value.")
        if str(rid).startswith("NFR") and not _HAS_NUMBER.search(text):
            questions.append(f"{rid}: what is the threshold and its unit?")
    for ac in acs:
        if isinstance(ac, dict):
            for word in sorted({m.group(0).lower() for m in _VAGUE.finditer(str(ac.get("then", "")))}):
                questions.append(f"{ac.get('id', '?')}: the expected result uses '{word}'. What is observable?")
    if not (spec.get("scope") or {}).get("write"):
        questions.append("scope: which files may change?")
    if spec.get("profile") == "critical" and not (spec.get("rollback") or {}).get("plan"):
        questions.append("rollback: what are the rollback steps for this critical change?")
    if not spec.get("security_requirements"):
        questions.append("security: does the change handle input, access control or sensitive data?")
    return {"questions": questions, "answers": [], "approved": False, "approval_authority": "human"}
