"""Core skills policy. Clients may only narrow it (disable optional skills, lower budgets).

Budgets are measured in UTF-8 bytes of the exact skill text consumed. They are
not tokens: no tokenizer is used.
"""

from factory_governance.canonical import digest

PHASES = ("specification", "tests", "implementation", "review", "audit")

SKILL_ROLES = ("architect", "tester", "developer", "reviewer", "auditor")

# The only role/phase combinations an agent may be prepared for.
PHASE_OF_ROLE = {
    "architect": "specification",
    "tester": "tests",
    "developer": "implementation",
    "reviewer": "review",
    "auditor": "audit",
}

# Governance task state (factory_governance.state) -> phase of the agent that acts next.
# States whose next step is the deterministic executor (TESTS_GENERATED, IMPLEMENTED,
# GREEN_VERIFIED) or terminal states have no agent phase and are absent on purpose.
PHASE_OF_STATE = {
    "DRAFT": "specification",
    "SPEC_VALIDATED": "specification",
    "AUTHORIZED": "tests",
    "RED_VERIFIED": "implementation",
    "REWORK_REQUIRED": "implementation",
    "SECURITY_VERIFIED": "review",
    "REVIEWED": "audit",
}

CAPABILITIES = (
    "read_spec", "read_repository", "read_catalog", "ask_human",
    "write_tests", "write_code", "emit_report", "emit_verdict",
)

DELIVERIES = ("claude-native", "inject", "codex-review")

LANGUAGES = ("any", "python", "typescript", "java", "php")

# Adapter used for an agent, by the provider declared in the project roster.
ADAPTER_OF_PROVIDER = {"anthropic": "claude", "opencode": "chat", "openai": "codex"}

# Delivery a skill must declare to reach the agent through each adapter.
# Claude: optional skills are materialized natively; mandatory ones are also injected,
# because native loading is at the model's discretion.
DELIVERY_REQUIRED = {
    "claude": {"optional": ("claude-native",), "mandatory": ("claude-native", "inject")},
    "chat": {"optional": ("inject",), "mandatory": ("inject",)},
    "codex": {"optional": ("codex-review",), "mandatory": ("codex-review",)},
}

SKILLS_POLICY = {
    "policy_version": "factory.skills-policy/v2",
    "budget_unit": "utf8_bytes",
    "phase_of_role": dict(PHASE_OF_ROLE),
    "phase_of_state": dict(PHASE_OF_STATE),
    "delivery_required": {a: {k: list(v) for k, v in rules.items()} for a, rules in DELIVERY_REQUIRED.items()},
    "role_capabilities": {
        "architect": ["read_spec", "read_repository", "read_catalog", "ask_human", "emit_report"],
        "tester": ["read_spec", "read_repository", "write_tests", "emit_report"],
        "developer": ["read_spec", "read_repository", "read_catalog", "write_code", "emit_report"],
        "reviewer": ["read_spec", "read_repository", "emit_report", "emit_verdict"],
        "auditor": ["read_spec", "read_repository", "emit_report", "emit_verdict"],
    },
    "role_budget_bytes": {
        "architect": 12000, "tester": 8000, "developer": 12000, "reviewer": 10000, "auditor": 12000,
    },
    "max_skill_file_bytes": 12288,
    "max_registry_bytes": 65536,
    "max_license_file_bytes": 32768,
    "frontmatter_keys": ["name", "description", "license"],
    # Paths a candidate change may never touch: they hold skills or agent instructions.
    # All of them are also in factory_governance CORE_POLICY.protected_paths (v2).
    "protected_skill_paths": [
        "factory_skills/**", ".factory/**", "**/.claude/**", "**/.agents/**", "**/.codex/**",
        "**/AGENTS.md", "**/CLAUDE.md", "**/SKILL.md",
    ],
}


def skills_policy_digest() -> str:
    return digest(SKILLS_POLICY)
