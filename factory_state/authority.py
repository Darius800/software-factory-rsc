"""Human authority and evidence provenance backed by GitHub.

Authorization (factory_governance.AuthorityVerifier):
  The owner posts an issue comment on the task's issue containing one fenced
  block tagged ``factory-authorization`` with the authorization payload (every
  field of factory.authorization/v1 except ``authority``). The trusted job
  records ``authority = {"mechanism": "factory-cloud-06", "attestation":
  "github-issue-comment:<owner>/<repo>#<issue>/<comment_id>"}``.
  GitHub authenticates who wrote a comment; a Git author name proves nothing,
  so commits are not used as identity. The verifier re-reads the comment with
  the API and requires: same repository and issue, the issue is open, the
  author is the configured owner (type User, association OWNER, not a bot or
  app), the comment was never edited, and its payload equals the
  authorization. A revoked nonce is refused.

Provenance (factory_governance.ProvenanceVerifier):
  Evidence counts only if the trusted job stored it in the state ref together
  with the producing run id, and the API confirms that run belongs to this
  repository, ran the expected caller workflow, called the Core pipeline at the
  pinned SHA, and that the producing job succeeded under the expected name.
"""

import json
import re
from typing import Any

from factory_governance.authorization import AuthorityResult
from factory_governance.canonical import canonical_bytes, digest
from factory_state import StateError
from factory_state.ledger import StateBook

BLOCK = re.compile(r"```factory-authorization\s*\n(.*?)\n```", re.S)
ATTESTATION = re.compile(r"^github-issue-comment:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#([0-9]+)/([0-9]+)$")


def payload_of(authorization: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in authorization.items() if k != "authority"}


def comment_body(authorization: dict[str, Any]) -> str:
    """Exact text the owner posts (canonical JSON keeps it unambiguous)."""
    return ("Factory authorization. Posting this comment authorizes exactly the operations below.\n\n"
            "```factory-authorization\n" + canonical_bytes(payload_of(authorization)).decode() + "\n```\n")


class GitHubCommentAuthority:
    def __init__(self, api: Any, owner: str, book: StateBook | None = None):
        self.api, self.owner, self.book = api, owner, book

    def verify(self, authorization: dict[str, Any]) -> AuthorityResult:
        try:
            self._check(authorization)
        except StateError as exc:
            return AuthorityResult(False, False, str(exc))
        return AuthorityResult(True, True, f"owner comment {authorization['authority']['attestation']}")

    def _check(self, auth: dict[str, Any]) -> None:
        if auth["authority"]["mechanism"] != "factory-cloud-06":
            raise StateError("unsupported authority mechanism")
        m = ATTESTATION.fullmatch(auth["authority"]["attestation"] or "")
        if not m:
            raise StateError("attestation is not a GitHub issue comment reference")
        repo, issue, comment_id = m.group(1), int(m.group(2)), m.group(3)
        if repo != auth["repository"] or repo != self.api.repository or issue != auth["issue"]:
            raise StateError("attestation names another repository or issue")
        if auth["authorizer"]["login"] != self.owner:
            raise StateError("authorizer is not the configured owner")
        status, c = self.api.request("GET", f"issues/comments/{comment_id}")
        if status != 200 or not isinstance(c, dict):
            raise StateError("authorization comment not readable", [f"HTTP {status}"])
        if not str(c.get("issue_url", "")).endswith(f"/repos/{repo}/issues/{issue}"):
            raise StateError("comment belongs to another issue")
        user = c.get("user") or {}
        if user.get("login") != self.owner or user.get("type") != "User":
            raise StateError("comment author is not the owner")
        if c.get("author_association") != "OWNER" or c.get("performed_via_github_app"):
            raise StateError("comment not written directly by the repository owner")
        if c.get("created_at") != c.get("updated_at"):
            raise StateError("authorization comment was edited")
        blocks = BLOCK.findall(c.get("body") or "")
        if len(blocks) != 1:
            raise StateError("comment must contain exactly one factory-authorization block")
        try:
            posted = json.loads(blocks[0])
        except ValueError as exc:
            raise StateError("authorization block is not JSON") from exc
        if digest(posted) != digest(payload_of(auth)):
            raise StateError("comment payload differs from the authorization")
        status, iss = self.api.request("GET", f"issues/{issue}")
        if status != 200 or iss.get("state") != "open" or "pull_request" in iss:
            raise StateError("issue is not an open issue")
        if self.book is not None and self.book.is_revoked(auth["nonce"]):
            raise StateError("authorization revoked")


class GitHubRunProvenance:
    """Attests evidence stored by a trusted job of an expected run."""

    def __init__(self, api: Any, book: StateBook, task_id: str, caller_workflow: str, core_repository: str,
                 core_sha: str, trusted_jobs: dict[str, str]):
        # trusted_jobs: evidence class -> job name that may produce it (e.g. {"execution": "execute"}).
        self.api, self.book, self.task_id = api, book, task_id
        self.caller_workflow, self.core_repository, self.core_sha = caller_workflow, core_repository, core_sha
        self.trusted_jobs = trusted_jobs
        self._runs: dict[str, dict] = {}

    def attest(self, evidence: dict[str, Any]) -> str | None:
        stored = self.book.evidence(self.task_id).get(digest(evidence)[7:])
        if stored is None or stored["record"] != evidence:
            return None
        cls = evidence["executor"]["class"]
        job = self.trusted_jobs.get(cls)
        run_id = evidence["run"]["id"]
        attempt = evidence["run"]["attempt"]
        if (job is None or evidence["run"]["job"] != job or stored["producer"].get("job") != job
                or stored["producer"].get("run_id") != run_id):
            return None
        run = self._run(run_id)
        if run is None:
            return None
        core = f"{self.core_repository}/.github/workflows/factory-pipeline.yml"
        pinned = any((r.get("path") or "").split("@")[0] == core and r.get("sha") == self.core_sha
                     for r in run.get("referenced_workflows") or [])
        if run.get("path") != self.caller_workflow or not pinned:
            return None
        if int(attempt) != int(run.get("run_attempt", 0)):
            return None
        status, data = self.api.request("GET", f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("jobs"), list):
            return None
        if data.get("total_count") != len(data["jobs"]):
            return None
        matches = [item for item in data["jobs"] if item.get("name") == job]
        if len(matches) != 1 or matches[0].get("conclusion") != "success":
            return None
        return cls

    def _run(self, run_id: str) -> dict | None:
        if run_id not in self._runs:
            status, run = self.api.request("GET", f"actions/runs/{run_id}")
            if status != 200 or not isinstance(run, dict):
                return None
            if (run.get("repository") or {}).get("full_name") != self.api.repository:
                return None
            self._runs[run_id] = run
        return self._runs[run_id]
