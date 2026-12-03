"""Software Factory ASDD governance core.

Pure, deterministic, offline library. No model calls, no network, no secrets,
no execution of generated code. It validates contracts and decides state
transitions; it never merges, pushes or runs agents.
"""

GOVERNANCE_VERSION = "0.1.0"


class GovernanceError(Exception):
    """Raised when a contract or transition is refused. Always fail closed."""

    def __init__(self, message: str, errors: list[str] | None = None):
        self.errors = list(errors or [])
        detail = f": {'; '.join(self.errors)}" if self.errors else ""
        super().__init__(f"{message}{detail}")
