"""Extension points for future integrations. Interfaces only: nothing here is implemented.

Every integration must return data that governance consumes through the
evidence contract (evidence.py). None of them can change Core policy,
contracts or validators, and none receives secrets from this package.
"""

from typing import Any, Protocol


class SkillsRegistry(Protocol):
    """Vendored skills pinned by sha256; never auto-installed."""

    def resolve(self, name: str, version: str) -> dict[str, Any]: ...


class PromptCompressor(Protocol):
    """E.g. Caveman. Must preserve every requirement, path and number verbatim."""

    def compress(self, text: str) -> str: ...


class ScannerAdapter(Protocol):
    """Gitleaks, Semgrep, OSV-Scanner, Zizmor. Runs in the executor plane only."""

    name: str

    def evidence_kind(self) -> str: ...


class ReviewLens(Protocol):
    """Threat Modeling, Secure Coding checklists. Produce agent_verdict evidence."""

    name: str

    def applies(self, spec: dict[str, Any]) -> bool: ...


class ProjectAdapter(Protocol):
    """Python, TypeScript, Java, PHP. Maps acceptance criteria to test commands."""

    language: str

    def test_command(self, criteria: list[str]) -> list[str]: ...


INTEGRATIONS = {
    "skills_registry": "NOT_IMPLEMENTED",
    "caveman": "NOT_IMPLEMENTED",
    "threat_modeling": "NOT_IMPLEMENTED",
    "secure_coding": "NOT_IMPLEMENTED",
    "gitleaks": "NOT_IMPLEMENTED",
    "semgrep": "NOT_IMPLEMENTED",
    "osv_scanner": "NOT_IMPLEMENTED",
    "zizmor": "NOT_IMPLEMENTED",
    "adapter_python": "NOT_IMPLEMENTED",
    "adapter_typescript": "NOT_IMPLEMENTED",
    "adapter_java": "NOT_IMPLEMENTED",
    "adapter_php": "NOT_IMPLEMENTED",
}
