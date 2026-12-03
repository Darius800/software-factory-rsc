"""Untrusted execution domain for the Software Factory.

The sandbox runs candidate code (generated code, generated tests, builds,
candidate dependencies) on an ephemeral GitHub-hosted Ubuntu runner that holds
no secrets and no write token, inside:

  - a dedicated unprivileged user with no sudo rights;
  - new PID, mount, IPC and UTS namespaces (the harness and runner processes
    are invisible; /proc is remounted);
  - a new network namespace with no interfaces up, except in the explicit
    dependency "prepare" phase;
  - no_new_privs, an empty capability bounding set and resource limits;
  - tmpfs over the runner home, /tmp and the runner temp directory (which hold
    GITHUB_OUTPUT, GITHUB_ENV and other runner files);
  - read-only bind mounts for trusted inputs (independent tests, oracle).

Trusted results never come from files the candidate can write: acceptance
tests run in oracle mode, where the trusted harness keeps the expected values
and only asks the sandbox to evaluate calls (factory_exec.oracle).

Directory changes, chmod or ``permissions: {}`` alone are not isolation; this
package refuses to run when the sandbox cannot be set up (fail closed).
"""

from factory_governance import GovernanceError


class ExecError(GovernanceError):
    """Raised when isolated execution cannot be guaranteed. Fail closed."""
