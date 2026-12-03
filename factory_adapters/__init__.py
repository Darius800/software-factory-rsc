"""Software Factory project adapters (Python, JavaScript/TypeScript, Java, PHP).

Adapters turn a detected project into fixed command templates and parse the
results. Commands come only from these approved templates; agents never
supply commands. Arguments are limited to validated repository-relative paths.

Every command is run by an executor (see factory_exec). Results produced by
candidate code are untrusted data: a native test framework running candidate
code in the same process can be made to report a false pass. Trusted
acceptance evidence comes from factory_exec's oracle runner instead; native
framework results are used for regressions and as supporting signals.
"""

from factory_governance import GovernanceError


class AdapterError(GovernanceError):
    """Raised when a project cannot be handled safely. Fail closed."""
