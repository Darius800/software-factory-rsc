"""Trusted stage dispatch and Core Actions Sandbox publication check."""

import base64
import os
import re
import subprocess
import shutil
import time
from dataclasses import replace
from datetime import datetime, timezone
from typing import Callable

from factory_governance.authorization import parse_time
from factory_governance.canonical import canonical_bytes, digest
from factory_governance.policy import policy_digest
from factory_governance.state import Task
from factory_pipeline import PipelineError, StageFailure, changeset, pipeline
from factory_pipeline.publisher import _head, _object
from factory_state.ledger import CORE_REPOSITORY, core_state_book
from factory_state.store import GitHubAPI

SANDBOX = "example-owner/factory-sandbox"
OWNER = "example-owner"
PATH = "factory-smoke.txt"
CONTENT = b"Software Factory synthetic distribution and publication check.\n"


_CAUSE_NAME = re.compile(r"[A-Z][A-Za-z0-9]{0,63}")
_CAUSE_STATUS = re.compile(r"HTTP [45][0-9]{2}")


def persistence_failure(code: str, message: str, cause: BaseException, outcome: str = "received") -> StageFailure:
    """A stage-persistence failure whose diagnostic names the cause without exposing it.

    Only the exception class name and, for a refused GitHub call, its HTTP status are
    kept: never the message, paths, SHAs, ledger contents or provider output.
    """
    failure = StageFailure(code, outcome, message)
    name = type(cause).__name__
    if _CAUSE_NAME.fullmatch(name):
        failure.diagnostic["cause"] = name
    errors = getattr(cause, "errors", None)
    status = next((detail for detail in errors if isinstance(detail, str) and _CAUSE_STATUS.fullmatch(detail)),
                  None) if isinstance(errors, list) else None
    if status is not None:
        failure.diagnostic["http_status"] = int(status[5:])
    return failure


def advance(
    ctx: pipeline.Context, *, tester: Callable[[Task], dict],
    developer: Callable[[Task], dict], executor: pipeline.Executor,
    scanner: Callable[[dict[str, bytes], dict[str, bytes]], tuple[list, dict]],
    reviewer: Callable[[Task], dict], auditor: Callable[[Task], dict],
    auditor_accredited: bool = False,
    reviewer_is_inference: bool = False,
    auditor_recovery: Callable[[str, dict], dict | None] | None = None,
) -> Task | None:
    """Run one stage from durable state. The trusted caller must serialize calls per repository."""
    task = pipeline._load(ctx)
    state = task.state
    operations = {
        "AUTHORIZED": "generate_tests",
        "TESTS_GENERATED": "verify",
        "RED_VERIFIED": "implement",
        "REWORK_REQUIRED": "implement",
        "IMPLEMENTED": "verify",
        "GREEN_VERIFIED": "verify",
        "SECURITY_VERIFIED": "review",
        "REVIEWED": "audit",
        "AUDITED": "audit",
    }
    fast = ctx.execution_profile == "fast"
    if fast:
        operations["GREEN_VERIFIED"] = "review"      # FAST: no security stage
    if not ctx.audit_enabled:
        operations["REVIEWED"] = "review"            # verdict right after review
    if state not in operations:
        return task
    pipeline.validate_capabilities(ctx.project, ctx.spec)
    if state in ("REVIEWED", "AUDITED") and ctx.audit_enabled and auditor_accredited is not True:
        raise PipelineError("NOT_READY: Auditor accreditation required")

    ctx.check_budget()
    auth = pipeline._artifact(ctx, "authorization.json")
    active = ctx.book.active_task()
    if (not task.authorization.executable or operations[state] not in task.authorization.operations
            or not active or active.get("task_id") != ctx.task_id
            or active.get("authorization_digest") != task.authorization.authorization_digest
            or ctx.book.is_revoked(auth["nonce"]) or auth["policy_digest"] != policy_digest()
            or parse_time(ctx.clock()) >= parse_time(auth["expires_at"])
            or not ctx.authority.verify(auth).authenticated):
        raise PipelineError("controller stage lacks current authority")

    def persist(stage):
        def run(book):
            staged = replace(ctx, book=book, log=[])
            if (pipeline._load(staged) != task or book.is_revoked(auth["nonce"])
                    or parse_time(ctx.clock()) >= parse_time(auth["expires_at"])):
                raise PipelineError("stage state or authority changed before commit")
            result = stage(staged)
            ctx.check_budget()
            if parse_time(ctx.clock()) >= parse_time(auth["expires_at"]):
                raise PipelineError("authorization expired during stage")
            if not ctx.authority.verify(auth).authenticated:
                raise PipelineError("authorization withdrawn during stage")
            if result is not None and result.state in ("GO", "READY_FOR_MERGE"):
                book.release(ctx.task_id, result.state)
            return result, staged.log
        result, log = ctx.book.transaction(run, f"factory: finish {state} for {ctx.task_id}")
        ctx.log.extend(log)
        return result

    def invoke(provider, recover=None):
        snapshot = pipeline.task_to_json(task)
        key = digest(snapshot)[7:]
        # The hosted run and stage runner that reserve a call; binds a later unknown outcome.
        identity = ({"id": ctx.run["id"], "attempt": ctx.run["attempt"], "runner": ctx.runner}
                    if ctx.runner else None)
        try:
            receipt = ctx.book.call_receipt(ctx.task_id, key)
            # Replay: follow write-once recovery links to the latest independent attempt.
            while receipt is not None and receipt["status"] in ("invalid", "reserved"):
                successor = ctx.book.recovered_call(ctx.task_id, key)
                if successor is None:
                    break
                key, receipt = successor, ctx.book.call_receipt(ctx.task_id, successor)
        except Exception as exc:
            raise StageFailure("receipt_read", "unknown", "inference receipt read failed") from exc
        reserved = False
        if receipt is not None:
            if receipt["status"] == "received":
                return receipt["response"]
            stored = receipt.get("diagnostic") or {}
            # Only an explicit owner recovery reopens an invalid receipt or a reservation of
            # unknown outcome; nothing is ever retried automatically.
            authorized = (recover(key, receipt) if receipt["status"] in ("invalid", "reserved")
                          and recover is not None else None)
            if authorized is None:
                if receipt["status"] in ("invalid", "rejected"):
                    raise StageFailure(stored["code"], stored["outcome"], "terminal inference receipt",
                                       stored.get("http_status"))
                raise StageFailure("inference_reserved", "unknown",
                                   "NOT_READY: inference outcome unknown; refusing duplicate call")
            try:
                ctx.check_budget()
                limits = {} if ctx.inference_limit is None else {"limit": ctx.inference_limit}
                key = ctx.book.reserve_recovery(ctx.task_id, key, authorized, snapshot, auth, run=identity,
                                                **limits)
            except Exception as exc:
                raise StageFailure("recovery_reservation", "unknown",
                                   "NOT_READY: audit recovery could not be reserved") from exc
            reserved = True
            print(canonical_bytes({"recovery": "reserved", "call_key": key,
                                   "invalid_receipt": (authorized.get("invalid_receipt")
                                                       or authorized["reserved_receipt"])["key"]}).decode(), flush=True)

        def record(response=None, *, failure=None):
            try:
                ctx.check_budget()
                limits = {} if ctx.inference_limit is None else {"limit": ctx.inference_limit}
                ctx.book.record_call(ctx.task_id, key, snapshot, auth, response, failure=failure,
                                     run=identity if response is None and failure is None else None, **limits)
            except Exception as exc:
                if failure is not None:
                    outcome = failure["outcome"]
                else:
                    outcome = "received" if response is not None else "unknown"
                code = "reservation_persistence" if outcome == "unknown" else "receipt_persistence"
                raise persistence_failure(code, "inference receipt persistence failed", exc, outcome) from exc

        if not reserved:
            record()
        if not ctx.authority.verify(auth).authenticated:
            raise PipelineError("authorization withdrawn before inference")
        ctx.call_key = key
        try:
            response = provider(task)
            if not isinstance(response, dict):
                raise StageFailure("provider_response_shape", "invalid", "NOT_READY: invalid provider response")
        except StageFailure as exc:
            if exc.diagnostic["outcome"] in ("rejected", "invalid"):
                record(failure=exc.diagnostic)
            elif exc.diagnostic["outcome"] == "unknown" and recover is not None and identity is not None:
                # Observation only; the reservation stays consumed. If this write is lost the
                # reservation simply cannot be recovered (fail closed).
                try:
                    ctx.book.record_unknown_outcome(ctx.task_id, key, snapshot, auth, exc.diagnostic, identity)
                except Exception:
                    print(canonical_bytes({"unknown_outcome": "not recorded", "call_key": key}).decode(),
                          flush=True)
            raise
        record(response)
        return response

    if state == "AUTHORIZED":
        output = invoke(tester)
        try:
            return persist(lambda staged: pipeline.tests(staged, output))
        except PipelineError:
            raise
        except Exception as exc:
            raise persistence_failure("tester_stage_persistence", "Tester stage persistence failed", exc) from exc
    if state == "TESTS_GENERATED":
        return persist(lambda staged: pipeline.red(staged, executor))
    if state in ("RED_VERIFIED", "REWORK_REQUIRED"):
        output = invoke(developer)
        try:
            return persist(lambda staged: pipeline.implement(staged, output))
        except PipelineError:
            raise
        except Exception as exc:
            raise persistence_failure("developer_stage_persistence", "Developer stage persistence failed", exc) from exc
    if state == "IMPLEMENTED":
        return persist(lambda staged: pipeline.green(staged, executor))
    if state == "GREEN_VERIFIED" and not fast:
        return persist(lambda staged: pipeline.security(staged, scanner))
    if state in ("GREEN_VERIFIED", "SECURITY_VERIFIED"):
        output = invoke(reviewer) if reviewer_is_inference else reviewer(task)
        return persist(lambda staged: pipeline.review(staged, output))
    if state == "REVIEWED" and ctx.audit_enabled:
        output = invoke(auditor, auditor_recovery)
        return persist(lambda staged: pipeline.audit(staged, output))
    return persist(pipeline.verdict)


def installation_api(*, publish: bool = False, pull_requests: bool = False, review_read: bool = False,
                     repository: str = SANDBOX, installation_variable: str = "FACTORY_APP_INSTALLATION_ID") -> GitHubAPI:
    app_id = os.environ["FACTORY_APP_ID"]
    installation_id = os.environ[installation_variable]
    if any(not re.fullmatch(r"[1-9][0-9]*", n) for n in (app_id, installation_id)):
        raise PipelineError("invalid GitHub App or installation ID")
    key = os.environ.pop("FACTORY_APP_PRIVATE_KEY")
    if not key:
        raise PipelineError("FACTORY_APP_PRIVATE_KEY is missing")
    node = shutil.which("node")
    if node is None:
        raise PipelineError("Node.js is required to sign the GitHub App JWT")
    now = int(time.time())
    signed = subprocess.run(
        [node, "-e", """
const fs = require('node:fs');
const crypto = require('node:crypto');
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const [iss, iat, exp] = process.argv.slice(1);
const payload = encode({alg: 'RS256', typ: 'JWT'}) + '.' + encode({iss, iat: Number(iat), exp: Number(exp)});
process.stdout.write(payload + '.' + crypto.sign('sha256', Buffer.from(payload), fs.readFileSync(0)).toString('base64url'));
""", app_id, str(now - 60), str(now + 540)],
        input=key.encode(), capture_output=True, timeout=10, env={},
    )
    if signed.returncode or not signed.stdout:
        raise PipelineError("GitHub App signing failed")
    jwt_api = GitHubAPI(signed.stdout.decode("ascii"), repository)
    permissions = {"contents": "write" if publish or pull_requests else "read", "issues": "read"}
    if pull_requests or review_read:
        permissions["pull_requests"] = "write" if pull_requests else "read"
    result = _object(jwt_api, "POST", f"/app/installations/{installation_id}/access_tokens", 201,
                     {"repositories": [repository.split("/")[1]], "permissions": permissions})
    token = result.get("token")
    if not isinstance(token, str) or not token:
        raise PipelineError("GitHub returned no installation token")
    api = GitHubAPI(token, repository)
    try:
        repos = _object(api, "GET", "/installation/repositories?per_page=2", 200)
        granted = result.get("permissions") or {}
        if (repos.get("total_count") != 1
                or [r["full_name"] for r in repos.get("repositories", [])] != [repository]
                or any(granted.get(k) != v for k, v in permissions.items())
                or set(granted) - permissions.keys() - {"metadata"}):
            raise PipelineError("installation token has unexpected scope")
    except Exception:
        api.request("DELETE", "/installation/token")
        raise
    return api


def owner_comment(api: GitHubAPI, comment_id: str, expected: str, created: str | None = None) -> str:
    comment = _object(api, "GET", f"issues/comments/{comment_id}", 200)
    issue_url = re.fullmatch(
        rf"https://api\.github\.com/repos/{re.escape(SANDBOX)}/issues/([1-9][0-9]*)",
        comment.get("issue_url") or "",
    )
    user = comment.get("user") or {}
    posted = comment.get("created_at")
    if (not issue_url or user.get("login") != OWNER or user.get("type") != "User"
            or comment.get("author_association") != "OWNER" or comment.get("performed_via_github_app")
            or not posted or posted != comment.get("updated_at") or (created and created != posted)
            or comment.get("body", "").strip() != expected):
        raise PipelineError("Sandbox smoke requires an unedited owner authorization comment")
    age = (datetime.now(timezone.utc) - parse_time(posted)).total_seconds()
    issue = _object(api, "GET", f"issues/{issue_url[1]}", 200)
    if not 0 <= age <= 86400 or issue.get("state") != "open" or "pull_request" in issue:
        raise PipelineError("Sandbox smoke authorization expired or its issue is closed")
    return posted


def smoke(core: GitHubAPI, api: GitHubAPI, comment_id: str, core_sha: str) -> str:
    if api.repository != SANDBOX or not re.fullmatch(r"[1-9][0-9]*", comment_id):
        raise PipelineError("invalid Sandbox or comment ID")
    if not re.fullmatch(r"[0-9a-f]{40}", core_sha):
        raise PipelineError("invalid Core revision")
    base = _head(api, "main")
    if base is None:
        raise PipelineError("Sandbox main does not exist")
    approval = f"factory-smoke/v1 {core_sha} {base}"
    posted = owner_comment(api, comment_id, approval)
    task_id = f"SMOKE-{comment_id}"
    branch = f"factory/{task_id.lower()}"
    nonce = f"factory-smoke/v1:{comment_id}"
    binding = digest({"approval": approval, "repository": SANDBOX, "comment": comment_id, "created": posted})
    book = core_state_book(core, SANDBOX)
    active = book.active_task()
    if not active:
        book.reserve(nonce, task_id, binding)
    elif active.get("task_id") != task_id or active.get("authorization_digest") != binding:
        raise PipelineError("another authorization holds the Sandbox ledger")

    base_tree = _object(api, "GET", f"git/commits/{base}", 200)["tree"]["sha"]
    listing = _object(api, "GET", f"git/trees/{base_tree}", 200)
    if listing.get("truncated") or any(entry["path"] == PATH for entry in listing["tree"]):
        raise PipelineError("synthetic file would overwrite a Sandbox entry")
    blob = _object(api, "POST", "git/blobs", 201, {
        "content": base64.b64encode(CONTENT).decode("ascii"), "encoding": "base64",
    })
    if blob.get("sha") != changeset.blob_sha(CONTENT):
        raise PipelineError("synthetic blob does not match approved bytes")
    tree = _object(api, "POST", "git/trees", 201, {"base_tree": base_tree, "tree": [
        {"path": PATH, "mode": "100644", "type": "blob", "sha": blob["sha"]},
    ]})
    message = f"test(factory): synthetic Sandbox check {comment_id}"
    name, email = changeset.AUTHOR
    identity = {"name": name, "email": email, "date": posted}
    commit = _object(api, "POST", "git/commits", 201, {
        "message": message, "tree": tree["sha"], "parents": [base], "author": identity, "committer": identity,
    })
    head = changeset.commit_sha(tree["sha"], base, message, int(parse_time(posted).timestamp()))
    if commit.get("sha") != head or _head(api, "main") != base:
        raise PipelineError("Sandbox base or generated commit differs")
    owner_comment(api, comment_id, approval, posted)
    existing = _head(api, branch)
    if existing is not None and (existing != head or book.publication_intent(nonce) != {
            "task_id": task_id, "branch": branch, "head": head}):
        raise PipelineError("synthetic Sandbox branch already exists")
    book.claim_publication(nonce, task_id, binding, branch, head, None)
    if existing is None:
        _object(api, "POST", "git/refs", 201, {"ref": f"refs/heads/{branch}", "sha": head})
    if _head(api, branch) != head or _object(api, "GET", f"git/commits/{head}", 200)["tree"]["sha"] != tree["sha"]:
        raise PipelineError("Sandbox publication could not be verified")
    book.finish_publication(nonce, task_id, branch, head, release=True)
    return head


def main() -> None:
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("GITHUB_REPOSITORY") != CORE_REPOSITORY
            or os.environ.get("GITHUB_REF") != "refs/heads/feat/factory-final-01"):
        raise PipelineError("controller requires the trusted Core integration branch")
    api = installation_api(publish=True)
    try:
        head = smoke(GitHubAPI(os.environ["FACTORY_CORE_TOKEN"], CORE_REPOSITORY), api,
                     os.environ["FACTORY_SMOKE_COMMENT_ID"], os.environ["GITHUB_SHA"])
        print(f"Verified synthetic Sandbox candidate: {head}")
    finally:
        status, _ = api.request("DELETE", "/installation/token")
        if status != 204:
            raise PipelineError("could not revoke Sandbox installation token", [f"HTTP {status}"])


if __name__ == "__main__":
    main()
