"""OPS-02 execution context: where the engine runs and where its state lives.

Two contexts are supported:

- ``core``: the controller runs in the Core repository itself
  (``CORE_REPOSITORY``) and keeps each client's state in a Core ref. This is
  the original single-repository deployment.
- ``project``: a private project repository calls the engine's reusable
  workflows. The job runs in the project's own private context (its logs,
  minutes, secrets and token), ``GITHUB_REPOSITORY`` is the project, and the
  durable state lives in a ref of that project. Private code, agent output and
  evidence never reach the public engine repository.

In the project context the caller pins the engine reusable workflow by full
SHA and passes the same repository and SHA as inputs. The reusable workflow
fetches the engine at exactly that SHA, verifies the runtime manifest, and
exports FACTORY_ENGINE_REPOSITORY, FACTORY_ENGINE_SHA and the literal
FACTORY_ENGINE_WORKFLOW path, which this module validates.
Anyone who can write to the project repository is part of the project's
trust base, including for its ledger ref.
"""
import os
import re
from dataclasses import dataclass

from factory_pipeline import PipelineError
from factory_state.ledger import CORE_REPOSITORY

ENGINE_WORKFLOWS = frozenset({".github/workflows/factory-route.yml", ".github/workflows/factory-stage.yml",
                              ".github/workflows/factory-schedule.yml"})
# Only the scheduler workflow's job token may dispatch runs (actions: write).
SCHEDULE_WORKFLOW = ".github/workflows/factory-schedule.yml"
# GitHub owners have no dots; a repository name is never "." or "..".
_REPOSITORY = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/(?!\.\.?$)[A-Za-z0-9_.-]{1,100}")
_SHA = re.compile(r"[0-9a-f]{40}")


@dataclass(frozen=True)
class ExecutionContext:
    mode: str                 # "core" or "project"
    repository: str           # repository whose token, logs and state the job uses
    engine_repository: str    # repository that provides the engine code and workflow
    engine_sha: str           # exact engine commit


def execution_context(env=None, project_repository: str | None = None) -> ExecutionContext:
    """Resolve and validate the context of the current GitHub Actions job (fail closed)."""
    env = os.environ if env is None else env
    repository = env.get("GITHUB_REPOSITORY", "")
    if env.get("GITHUB_ACTIONS") != "true" or not _REPOSITORY.fullmatch(repository):
        raise PipelineError("untrusted execution context")
    if repository.lower() == CORE_REPOSITORY.lower():
        sha = env.get("GITHUB_SHA", "")
        if not _SHA.fullmatch(sha):
            raise PipelineError("untrusted execution context")
        return ExecutionContext("core", repository, CORE_REPOSITORY, sha)
    engine = env.get("FACTORY_ENGINE_REPOSITORY", "")
    sha = env.get("FACTORY_ENGINE_SHA", "")
    path = env.get("FACTORY_ENGINE_WORKFLOW", "")
    if (not _REPOSITORY.fullmatch(engine) or not _SHA.fullmatch(sha) or path not in ENGINE_WORKFLOWS
            or engine.lower() == repository.lower()):
        raise PipelineError("project context requires a pinned engine reusable workflow")
    if project_repository is not None and project_repository.lower() != repository.lower():
        raise PipelineError("project context differs from the registered project repository")
    return ExecutionContext("project", repository, engine, sha)
