"""Authorization Contract (factory.authorization/v1).

Three separate questions, never conflated:
1. schema_valid  - the document is well formed.
2. bound         - it names this repository, issue, base SHA, spec digest,
                   project digest and Core policy digest, is unexpired, and the
                   authorizer is a declared human approver.
3. authenticated - an external authority proved a real human issued it.
                   Provided by an AuthorityVerifier. Until FACTORY-CLOUD-06 is
                   integrated the default verifier refuses everything (BLOCKED).

A JSON document saying approved=true is not authorization: unknown fields are
rejected and no field can grant authentication by itself. Documents with
authority.mechanism == "fixture" can never be authenticated nor executable.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

from factory_governance import GovernanceError
from factory_governance.canonical import digest
from factory_governance.policy import policy_digest
from factory_governance.schema import DIGEST, LOGIN, REPO, SHA40, TIMESTAMP, Const, Int, List, Nullable, Obj, Str, validate

SCHEMA_VERSION = "factory.authorization/v1"
OPERATIONS = ("generate_tests", "implement", "verify", "review", "audit", "publish_branch")
MECHANISMS = ("factory-cloud-06", "factory-delegation/v1", "fixture")
MAX_VALIDITY = timedelta(hours=24)
CLOCK_SKEW = timedelta(minutes=5)

AUTHORIZATION_SCHEMA = Obj({
    "schema_version": (Const(SCHEMA_VERSION), True),
    "authorizer": (Obj({
        "login": (Str(pattern=LOGIN), True),
        "kind": (Const("human"), True),
    }), True),
    "repository": (Str(pattern=REPO), True),
    "issue": (Int(1), True),
    "base_sha": (Str(pattern=SHA40), True),
    "spec_id": (Str(pattern=r"^[A-Z]{2,6}-[0-9]{4}$"), True),
    "spec_digest": (Str(pattern=DIGEST), True),
    "project_digest": (Str(pattern=DIGEST), True),
    "policy_digest": (Str(pattern=DIGEST), True),
    "nonce": (Str(pattern=r"^[A-Za-z0-9_-]{22,128}$"), True),
    "issued_at": (Str(pattern=TIMESTAMP), True),
    "expires_at": (Str(pattern=TIMESTAMP), True),
    "operations": (List(Str(enum=OPERATIONS), min_items=1), True),
    "authority": (Obj({
        "mechanism": (Str(enum=MECHANISMS), True),
        "attestation": (Nullable(Str(max_len=16384)), True),
    }), True),
})


@dataclass(frozen=True)
class AuthorityResult:
    authenticated: bool
    durable_replay_protection: bool
    detail: str


class AuthorityVerifier(Protocol):
    def verify(self, authorization: dict[str, Any]) -> AuthorityResult: ...


class NonceLedger(Protocol):
    def consume(self, nonce: str) -> bool:
        """Return True and record the nonce if unused; False if already seen."""


class Cloud06Unavailable:
    """Default verifier. FACTORY-CLOUD-06 is not available: refuse (fail closed)."""

    def verify(self, authorization: dict[str, Any]) -> AuthorityResult:
        return AuthorityResult(False, False, "BLOCKED: FACTORY-CLOUD-06 authority not integrated")


class InMemoryNonceLedger:
    """Process-local replay guard. NOT durable: offline use and tests only."""

    durable = False

    def __init__(self) -> None:
        self._seen: set[str] = set()

    def consume(self, nonce: str) -> bool:
        if nonce in self._seen:
            return False
        self._seen.add(nonce)
        return True


@dataclass(frozen=True)
class AuthorizationDecision:
    authorization_digest: str
    mechanism: str
    authenticated: bool
    durable_replay_protection: bool
    operations: tuple[str, ...]
    detail: str

    @property
    def executable(self) -> bool:
        """May a runner dispatch real agents under this authorization?"""
        return (self.authenticated and self.durable_replay_protection
                and self.mechanism != "fixture")


def parse_time(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def check_authorization(auth: Any, *, project: dict[str, Any], project_digest: str,
                        spec: dict[str, Any], spec_digest: str, now: datetime,
                        verifier: AuthorityVerifier, ledger: NonceLedger) -> AuthorizationDecision:
    errors = validate(AUTHORIZATION_SCHEMA, auth)
    if errors:
        raise GovernanceError("invalid authorization", errors)
    expected = {
        "repository": project["repository"],
        "issue": spec["source_issue"]["number"],
        "base_sha": spec["base_sha"],
        "spec_id": spec["spec_id"],
        "spec_digest": spec_digest,
        "project_digest": project_digest,
        "policy_digest": policy_digest(),
    }
    errors = [f"{k}: does not match" for k, v in expected.items() if auth[k] != v]
    if auth["authorizer"]["login"] not in project["human_approval"]["approvers"]:
        errors.append("authorizer: not a declared human approver")
    issued, expires = parse_time(auth["issued_at"]), parse_time(auth["expires_at"])
    if expires <= issued or expires - issued > MAX_VALIDITY:
        errors.append("expires_at: validity window invalid")
    if issued > now + CLOCK_SKEW:
        errors.append("issued_at: in the future")
    if now >= expires:
        errors.append("expires_at: authorization expired")
    if errors:
        raise GovernanceError("authorization not bound to this task", errors)
    mechanism = auth["authority"]["mechanism"]
    result = verifier.verify(auth)
    authenticated = result.authenticated and mechanism != "fixture"
    if not authenticated:
        raise GovernanceError("authorizer not authenticated", [result.detail if mechanism != "fixture"
                                                              else "fixture authorizations are never authenticated"])
    if not ledger.consume(auth["nonce"]):
        raise GovernanceError("authorization replay", ["nonce already used"])
    return AuthorizationDecision(
        authorization_digest=digest(auth), mechanism=mechanism, authenticated=True,
        durable_replay_protection=result.durable_replay_protection and getattr(ledger, "durable", False),
        operations=tuple(auth["operations"]), detail=result.detail,
    )
