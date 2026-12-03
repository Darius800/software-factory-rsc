"""Software Factory Skills Engine.

Pure, deterministic, offline library. It validates a versioned skills catalog,
selects skills for an agent role and phase, and renders offline provider
representations. It never runs a model, a provider, a skill, an installer or
any content from a skill, and it never dispatches agents.

Skill text is guidance for a model, not a security boundary. Isolation and
permissions must be enforced by trusted external mechanisms.
"""

from factory_governance import GovernanceError

SKILLS_VERSION = "0.1.0"


class SkillsError(GovernanceError):
    """Raised when the catalog, a selection or a rendering is refused. Fail closed."""
