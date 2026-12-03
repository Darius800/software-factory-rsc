"""Durable operational state for the Software Factory (rebuilt FACTORY-CLOUD-06 capabilities).

Each client's state lives in one git ref. Core-hosted state uses a per-client
ref in the controller repository. Updates use compare-and-swap: a new commit
whose parent is the commit the writer read, published with a non-forced ref
update. Two concurrent writers cannot both succeed; the loser re-reads and
retries or fails. Nonces, evidence and the audit trail survive runner restarts.
The controller must trust every principal with write or deletion access to the ref.

Only trusted jobs hold a token that can write this ref. Agent and execution
jobs never receive one. This is operational persistence, not agent memory.
"""

from factory_governance import GovernanceError


class StateError(GovernanceError):
    """Raised when durable state cannot be read or written safely. Fail closed."""


class ConflictError(StateError):
    """The ref moved since it was read (compare-and-swap lost)."""
