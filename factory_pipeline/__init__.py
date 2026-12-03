"""Software Factory multi-agent pipeline.

Agents never write to the repository directly. Their output becomes a
structured changeset, validated by trusted code outside any agent workspace,
applied to the base tree, hashed into a deterministic git commit and, after
every gate, published by a separate trusted job that rebuilds the same commit
from the validated changesets. Merging is always a human action.
"""

from factory_governance import GovernanceError


class PipelineError(GovernanceError):
    """Raised when a stage cannot proceed safely. Fail closed."""


class StageFailure(PipelineError):
    """Structured failure with a trusted diagnostic and no provider payload."""

    def __init__(self, code: str, outcome: str, message: str, http_status: int | None = None):
        super().__init__(message)
        self.diagnostic = {"code": code, "outcome": outcome}
        if type(http_status) is int and 100 <= http_status <= 599:
            self.diagnostic["http_status"] = http_status
