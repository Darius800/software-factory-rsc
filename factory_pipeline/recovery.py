"""Owner-authorized recovery of a terminally invalid Auditor receipt.

An invalid receipt blocks its task snapshot forever. The owner may authorize
exactly one further, independent Auditor call for it by posting, directly and
unedited, one ``factory-audit-recovery`` block on the specification issue.

The block binds the task, the original authorization digest, the exact bytes
of the invalid receipt (SHA-256), its failure code, the trusted run that
produced it, the candidate and tests SHAs, the policy digest and the budget.
The ledger consumes its nonce, links the invalid receipt to a new call key and
reserves that call in one CAS commit. Nothing relaxes the Auditor contract.

A reserved call whose outcome is unknown (the provider timed out) has no
receipt. It stays reserved and consumed forever and is never retried
automatically. The reserving run stores its identity with the reservation,
and on an unknown outcome durably records the diagnostic for that exact call.
The owner may authorize one further, independent call with a separate
``factory-audit-recovery-unknown`` block. That block binds the exact reserved
receipt bytes, the recorded failure code, and the failed run *and job*. They
must be the run that made this reservation, its recorded stage runner, and
the single failed Auditor job of a trusted run at the same engine SHA.
"""

import hashlib
import re
from datetime import timedelta
from typing import Any, Callable

from factory_governance.authorization import parse_time
from factory_governance.canonical import canonical_bytes, load_strict
from factory_pipeline import PipelineError

SCHEMA = "factory.audit-recovery/v1"
BLOCK = re.compile(r"```factory-audit-recovery\s*\n(.*?)\n```", re.S)
RECOVERABLE = ("auditor_pass_contract", "auditor_schema", "response_json", "response_shape")
MAX_VALIDITY = timedelta(hours=24)
_HEX40 = re.compile(r"[0-9a-f]{40}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_NONCE = re.compile(r"[A-Za-z0-9_-]{22,128}")
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
UNKNOWN_SCHEMA = "factory.audit-recovery-unknown/v1"
UNKNOWN_BLOCK = re.compile(r"```factory-audit-recovery-unknown\s*\n(.*?)\n```", re.S)
UNKNOWN_CODES = ("provider_timeout",)
RESERVED_RECEIPT = b'{"status":"reserved"}\n'
FIELDS = {"schema_version", "repository", "issue", "task_id", "stage", "authorization_digest",
          "candidate_sha", "tests_sha", "invalid_receipt", "failed_run", "budget", "policy_digest",
          "nonce", "issued_at", "expires_at"}
UNKNOWN_FIELDS = (FIELDS - {"invalid_receipt"}) | {"reserved_receipt"}
# kind -> (schema, fence, receipt field, allowed codes, fields, failed_run keys)
KINDS = {
    "invalid": (SCHEMA, BLOCK, "invalid_receipt", RECOVERABLE, FIELDS, {"id", "attempt"}),
    "unknown": (UNKNOWN_SCHEMA, UNKNOWN_BLOCK, "reserved_receipt", UNKNOWN_CODES, UNKNOWN_FIELDS,
                {"id", "attempt", "job"}),
}


def kind_of(recovery: dict) -> str:
    return "unknown" if recovery.get("schema_version") == UNKNOWN_SCHEMA else "invalid"


def receipt_of(recovery: dict) -> dict:
    return recovery[KINDS[kind_of(recovery)][2]]


def budget_of(project: dict) -> dict:
    budget = project["budget"]
    return {"max_recovery_calls": 1, "max_agent_invocations_per_task": budget["max_agent_invocations_per_task"],
            "max_minutes_per_run": budget["max_minutes_per_run"], "max_runs_per_day": budget["max_runs_per_day"]}


def build(*, task_id: str, auth: dict, auth_digest: str, task: dict, invalid_key: str, receipt_bytes: bytes,
          failed_run: dict, project: dict, nonce: str, issued_at: str, expires_at: str,
          code: str | None = None) -> dict:
    """Recovery block derived only from durable state; the owner reviews and posts it unedited.

    With ``code`` (the diagnostic printed by the failed job) it builds the
    unknown-outcome block for a reserved receipt; otherwise the invalid one.
    """
    receipt = load_strict(receipt_bytes)
    if code is not None:
        if receipt_bytes != RESERVED_RECEIPT:
            raise PipelineError("unknown-outcome recovery requires a reserved receipt")
        schema, field, bound = UNKNOWN_SCHEMA, "reserved_receipt", code
    else:
        schema, field, bound = SCHEMA, "invalid_receipt", receipt["diagnostic"]["code"]
    block = {
        "schema_version": schema, "repository": auth["repository"], "issue": auth["issue"], "task_id": task_id,
        "stage": "auditor", "authorization_digest": auth_digest, "candidate_sha": task["candidate_sha"],
        "tests_sha": task["tests_sha"],
        field: {"key": invalid_key, "sha256": hashlib.sha256(receipt_bytes).hexdigest(), "code": bound},
        "failed_run": failed_run, "budget": budget_of(project), "policy_digest": auth["policy_digest"],
        "nonce": nonce, "issued_at": issued_at, "expires_at": expires_at}
    return validate(block, kind_of(block))


def comment_body(recovery: dict) -> str:
    """Exact text the owner posts, as canonical JSON."""
    if kind_of(recovery) == "unknown":
        return ("Factory audit recovery. Posting this comment authorizes exactly one further Auditor call "
                "for the reserved call of unknown outcome below. The reserved call stays consumed."
                "\n\n```factory-audit-recovery-unknown\n" + canonical_bytes(recovery).decode() + "\n```\n")
    return ("Factory audit recovery. Posting this comment authorizes exactly one further Auditor call "
            "for the invalid receipt below.\n\n```factory-audit-recovery\n"
            + canonical_bytes(recovery).decode() + "\n```\n")


def validate(recovery: Any, kind: str = "invalid") -> dict:
    """Strict shape check for one block kind; binding checks happen against durable state."""
    def bad(reason):
        raise PipelineError("invalid audit recovery authorization", [reason])

    schema, _, field, codes, fields, run_keys = KINDS[kind]
    if not isinstance(recovery, dict) or set(recovery) != fields:
        bad("fields")
    if recovery["schema_version"] != schema or recovery["stage"] != "auditor":
        bad("schema")
    if not all(isinstance(recovery[k], str) and _HEX40.fullmatch(recovery[k]) for k in ("candidate_sha", "tests_sha")):
        bad("sha")
    if not isinstance(recovery["nonce"], str) or not _NONCE.fullmatch(recovery["nonce"]):
        bad("nonce")
    if not all(isinstance(recovery[k], str) and _STAMP.fullmatch(recovery[k]) for k in ("issued_at", "expires_at")):
        bad("time")
    issued, expires = parse_time(recovery["issued_at"]), parse_time(recovery["expires_at"])
    if not issued < expires <= issued + MAX_VALIDITY:
        bad("validity")
    receipt = recovery[field]
    if (not isinstance(receipt, dict) or set(receipt) != {"key", "sha256", "code"}
            or not isinstance(receipt["key"], str) or not _HEX64.fullmatch(receipt["key"])
            or not isinstance(receipt["sha256"], str) or not _HEX64.fullmatch(receipt["sha256"])
            or receipt["code"] not in codes):
        bad(field)
    run = recovery["failed_run"]
    if (not isinstance(run, dict) or set(run) != run_keys or not isinstance(run["id"], str)
            or not re.fullmatch(r"[1-9][0-9]*", run["id"]) or type(run["attempt"]) is not int or run["attempt"] < 1
            or ("job" in run_keys and (not isinstance(run["job"], str)
                                       or not re.fullmatch(r"[1-9][0-9]*", run["job"])))):
        bad("failed_run")
    if type(recovery["issue"]) is not int or not isinstance(recovery["repository"], str):
        bad("target")
    budget = recovery["budget"]
    if (not isinstance(budget, dict) or budget.get("max_recovery_calls") != 1
            or any(type(v) is not int for v in budget.values())):
        bad("budget")
    return recovery


def _direct_owner_comment(comment: dict, owner: str, repository: str, issue: int) -> bool:
    user = comment.get("user") or {}
    return (str(comment.get("issue_url", "")).endswith(f"/repos/{repository}/issues/{issue}")
            and user.get("login") == owner and user.get("type") == "User"
            and comment.get("author_association") == "OWNER" and not comment.get("performed_via_github_app")
            and comment.get("created_at") == comment.get("updated_at"))


def find(api: Any, owner: str, repository: str, issue: int, invalid_key: str,
         kind: str = "invalid") -> tuple[dict, str] | None:
    """The single direct, unedited owner recovery of this kind for this receipt, or None.

    More than one candidate for the same receipt is ambiguous and refused.
    """
    fence, field = KINDS[kind][1], KINDS[kind][2]
    status, comments = api.request("GET", f"issues/{issue}/comments?per_page=100")
    if status != 200 or not isinstance(comments, list) or len(comments) >= 100:
        raise PipelineError("NOT_READY: recovery comments unreadable or incomplete", [f"HTTP {status}"])
    found = []
    for comment in comments:
        if not isinstance(comment, dict):
            continue
        blocks = fence.findall(comment.get("body") or "")
        if not blocks:
            continue
        if len(blocks) != 1 or not _direct_owner_comment(comment, owner, repository, issue):
            continue
        try:
            recovery = validate(load_strict(blocks[0]), kind)
        except (PipelineError, ValueError):
            continue
        if recovery[field]["key"] == invalid_key:
            found.append((recovery, str(comment.get("id"))))
    if len(found) > 1:
        raise PipelineError("NOT_READY: ambiguous audit recovery authorizations for one receipt")
    return found[0] if found else None


def still_posted(api: Any, owner: str, repository: str, issue: int, comment_id: str, recovery: dict) -> bool:
    status, comment = api.request("GET", f"issues/comments/{comment_id}")
    if status != 200 or not isinstance(comment, dict) or not _direct_owner_comment(comment, owner, repository, issue):
        return False
    blocks = KINDS[kind_of(recovery)][1].findall(comment.get("body") or "")
    try:
        return len(blocks) == 1 and load_strict(blocks[0]) == recovery
    except ValueError:
        return False


def check_binding(recovery: dict, *, task_id: str, repository: str, issue: int, auth: dict, auth_digest: str,
                  candidate_sha: str, tests_sha: str, receipt: dict, receipt_sha256: str, policy: str,
                  budget: dict, now: str, run_trusted: Callable[..., bool]) -> None:
    """Every binding must match durable state exactly; any difference refuses the recovery."""
    bound = receipt_of(recovery)
    if kind_of(recovery) == "unknown":
        # The reservation is never rewritten: it must still be exactly the bare reserved marker.
        receipt_ok = (receipt == {"status": "reserved"} and bound["sha256"] == receipt_sha256
                      == hashlib.sha256(RESERVED_RECEIPT).hexdigest())
    else:
        receipt_ok = (receipt.get("status") == "invalid" and bound["sha256"] == receipt_sha256
                      and bound["code"] == (receipt.get("diagnostic") or {}).get("code"))
    checks = {
        "task": recovery["task_id"] == task_id,
        "repository": recovery["repository"] == repository and recovery["issue"] == issue == auth["issue"],
        "authorization": recovery["authorization_digest"] == auth_digest,
        "candidate": recovery["candidate_sha"] == candidate_sha and recovery["tests_sha"] == tests_sha,
        "receipt": receipt_ok,
        "policy": recovery["policy_digest"] == policy == auth["policy_digest"],
        "budget": recovery["budget"] == budget,
        "window": (parse_time(recovery["issued_at"]) <= parse_time(now) < parse_time(recovery["expires_at"])
                   and parse_time(recovery["expires_at"]) <= parse_time(auth["expires_at"])),
        "nonce": recovery["nonce"] != auth["nonce"],
    }
    failed = sorted(name for name, ok in checks.items() if not ok)
    if failed:
        raise PipelineError("NOT_READY: audit recovery binding refused", failed)
    if not run_trusted(*(recovery["failed_run"][k] for k in ("id", "attempt", "job") if k in recovery["failed_run"])):
        raise PipelineError("NOT_READY: audit recovery names an untrusted or non-failed run")


def latest_invalid_call(task: dict, read_call: Callable[[str], bytes],
                        read_recovery: Callable[[str], bytes | None]) -> tuple[str, bytes]:
    """Follow durable recovery links and return the newest unresolved receipt: invalid, or
    reserved with an unknown outcome. A received or rejected receipt is not recoverable."""
    from factory_governance.canonical import digest
    key, seen = digest(task)[7:], set()
    while True:
        if key in seen:
            raise PipelineError("audit recovery chain contains a cycle")
        seen.add(key)
        receipt = read_call(key)
        if load_strict(receipt).get("status") not in ("invalid", "reserved"):
            raise PipelineError("the current Auditor receipt is not invalid or reserved")
        link_bytes = read_recovery(key)
        if link_bytes is None:
            return key, receipt
        link = load_strict(link_bytes)
        successor = link.get("call_key")
        if (set(link) != {"call_key", "recovery_digest", "invalid_receipt_sha256"}
                or not isinstance(successor, str) or not _HEX64.fullmatch(successor) or successor == key
                or link.get("invalid_receipt_sha256") != hashlib.sha256(receipt).hexdigest()
                or not isinstance(link.get("recovery_digest"), str)
                or not _HEX64.fullmatch(link["recovery_digest"])):
            raise PipelineError("audit recovery link is malformed")
        key = successor


def main(argv: list[str] | None = None) -> int:
    """Print the exact recovery comment for an invalid Auditor receipt, read from a fetched state ref.

    python -B -m factory_pipeline.recovery <state-ref> <project> <spec_key> <task_id> <run_id> <run_attempt>
        [<job_id> <code>]

    A reserved receipt (unknown outcome) needs the failed Auditor job ID and the
    diagnostic code that job printed, for example ``provider_timeout``.
    """
    import subprocess
    import sys
    from datetime import datetime, timezone
    from uuid import uuid4
    from factory_governance.canonical import digest
    from factory_governance.policy import policy_digest
    from factory_pipeline.registry import registered_task

    ref, project_id, spec_key, task_id, run_id, attempt, *unknown = (argv if argv is not None else sys.argv[1:])

    def blob(path):
        return subprocess.run(["git", "show", f"{ref}:tasks/{task_id}/{path}"], capture_output=True,
                              check=True).stdout

    registered = registered_task(project_id, spec_key)
    auth_bytes, task_bytes = blob("artifacts/authorization.json"), blob("task.json")
    auth, task = load_strict(auth_bytes), load_strict(task_bytes)
    if task["state"] != "REVIEWED" or auth["policy_digest"] != policy_digest():
        raise PipelineError("task is not awaiting the Auditor or policy changed")
    def optional_blob(path):
        result = subprocess.run(["git", "show", f"{ref}:tasks/{task_id}/{path}"], capture_output=True)
        return result.stdout if result.returncode == 0 else None

    key, receipt_bytes = latest_invalid_call(task, lambda item: blob(f"calls/{item}.json"),
                                              lambda item: optional_blob(f"recoveries/{item}.json"))
    reserved = receipt_bytes == RESERVED_RECEIPT
    if len(unknown) != (2 if reserved else 0):
        raise PipelineError("a reserved receipt needs <job_id> <code>; an invalid one takes neither")
    failed_run = {"id": run_id, "attempt": int(attempt), **({"job": unknown[0]} if reserved else {})}
    if reserved:
        observed = optional_blob(f"outcomes/{key}.json")
        observed = load_strict(observed) if observed else None
        if (observed is None or observed["code"] != unknown[1]
                or {"id": observed["run"]["id"], "attempt": observed["run"]["attempt"]}
                != {"id": run_id, "attempt": int(attempt)}):
            raise PipelineError("the reserved call has no durable unknown outcome for this run and code")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    issued = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires = min(parse_time(auth["expires_at"]), now + MAX_VALIDITY).strftime("%Y-%m-%dT%H:%M:%SZ")
    block = build(task_id=task_id, auth=auth, auth_digest=digest(auth), task=task, invalid_key=key,
                  receipt_bytes=receipt_bytes, failed_run=failed_run,
                  project=registered.project, nonce=uuid4().hex, issued_at=issued, expires_at=expires,
                  code=unknown[1] if reserved else None)
    sys.stdout.write(comment_body(block))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
