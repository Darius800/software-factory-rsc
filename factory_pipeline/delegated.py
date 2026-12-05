"""Convert a direct owner grant into a bounded registered-task authorization."""

from factory_governance import GovernanceError
from factory_governance.authorization import AuthorityResult, MAX_VALIDITY, parse_time
from factory_governance.canonical import digest
from factory_governance.delegation import check_delegated_spec
from factory_state import StateError
from factory_state.delegation import DelegationQuota, authenticate_grant


def is_tester_revocation_grant(grant):
    return grant.get("operations") == ["generate_tests", "verify"] and grant.get("budget") == {
        "max_tasks": 1, "max_agent_invocations_per_task": 1, "max_minutes_per_run": 10, "max_runs_per_day": 1,
    }


class DelegatedAuthority:
    durable = True

    def __init__(self, api, registered, book, task_id, comment_id, grant, spec=None):
        self.api, self.registered, self.book = api, registered, book
        self.task_id, self.comment_id, self.grant = task_id, int(comment_id), grant
        # The effective specification: a batch task's stored live-base spec when it has one.
        self.project, self.spec = registered.project, spec if spec is not None else registered.spec
        # A batch grant lives on its own queue issue; a single-task grant on the spec issue.
        self.issue = grant.get("issue", self.spec["source_issue"]["number"])

    def authorization(self, issued_at):
        grant = self.grant
        issued = parse_time(issued_at)
        spec_hash = check_delegated_spec(grant, self.project, self.spec, now=issued,
                                         operations=tuple(grant["operations"]))
        attestation = f"github-issue-comment:{self.spec['repository']}#{self.issue}/{self.comment_id}"
        expires = min(parse_time(grant["expires_at"]), issued + MAX_VALIDITY)
        return {
            "schema_version": "factory.authorization/v1",
            "authorizer": {"login": grant["owner"], "kind": "human"},
            "repository": self.spec["repository"], "issue": self.spec["source_issue"]["number"],
            "base_sha": self.spec["base_sha"], "spec_id": self.spec["spec_id"],
            "spec_digest": spec_hash, "project_digest": grant["project_digest"],
            "policy_digest": grant["policy_digest"],
            "nonce": digest({"grant": digest(grant), "spec": spec_hash})[7:],
            "issued_at": issued_at, "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "operations": grant["operations"],
            "authority": {"mechanism": "factory-delegation/v1", "attestation": attestation},
        }

    def verify(self, authorization):
        try:
            now = parse_time(self.book.clock())
            if (authorization != self.authorization(authorization["issued_at"])
                    or now >= parse_time(authorization["expires_at"])
                    or self.book.is_revoked(authorization["nonce"])):
                raise StateError("derived authorization mismatch, expired or revoked")
            receipt = authenticate_grant(self.api, self.grant, self.project, owner=self.registered.owner,
                                         issue=self.issue, comment_id=self.comment_id, now=now)
        except (GovernanceError, StateError):
            return AuthorityResult(False, False, "delegation is not current")
        return AuthorityResult(True, True, f"owner grant {receipt['grant_digest']}")

    def reserve(self, authorization):
        return DelegationQuota(self.book).reserve(
            self.grant, self.project, task_id=self.task_id, child_nonce=authorization["nonce"],
            authorization_digest=digest(authorization),
        )


class DelegatedAdmission:
    durable = True

    def __init__(self, authority, authorization):
        self.authority, self.authorization = authority, authorization

    def consume(self, nonce):
        if nonce != self.authorization["nonce"]:
            return False
        self.authority.reserve(self.authorization)
        return True
