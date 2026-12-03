"""Software Factory DevSecOps Engine.

Runs pinned, checksum-verified scanners (Gitleaks, Semgrep CE, OSV-Scanner,
Zizmor, Actionlint, ShellCheck) with rules and configuration from the trusted
Core only. Candidate configuration files and inline suppressions are ignored.
Produces structured results, a blocking decision per profile and evidence
records bound to the candidate SHA.

Statuses per scanner:
  PASS            ran, no blocking finding
  FAIL            ran, at least one blocking finding
  ERROR           scanner failed, timed out or produced unparseable output
  NOT_APPLICABLE  deterministic detection found nothing this scanner covers
  SKIPPED         not run (for example the binary is missing); never acceptable for GO
"""

from factory_governance import GovernanceError

SECURITY_VERSION = "0.1.0"


class SecurityError(GovernanceError):
    """Raised when a scan cannot be trusted or a security input is refused. Fail closed."""
