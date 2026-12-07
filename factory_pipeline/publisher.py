"""Git Data publication from a trusted controller job.

The caller supplies a repository-scoped API and the last durably recorded
published head. The candidate never runs in this process.
"""

import base64
from contextlib import nullcontext
import re
from datetime import datetime, timezone
from typing import Any

from factory_governance.authorization import parse_time
from factory_governance.canonical import digest
from factory_governance.policy import policy_digest
from factory_pipeline import PipelineError, changeset
from factory_pipeline.git_publication import for_api
from factory_state.store import GitHubAPI
from factory_pipeline.pipeline import Context, _artifact, _load, publication_plan, verify_publication


def _object(api: Any, method: str, path: str, status: int, body: dict | None = None) -> dict:
    code, result = api.request(method, path, body)
    if code != status or not isinstance(result, dict):
        raise PipelineError("GitHub publication request refused", [f"{method} {path}: HTTP {code}"])
    return result


def _head(api: Any, branch: str) -> str | None:
    code, result = api.request("GET", f"git/ref/heads/{branch}")
    if code == 404:
        return None
    obj = result.get("object") if code == 200 and isinstance(result, dict) else None
    head = obj.get("sha") if isinstance(obj, dict) else None
    if not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{40}", head):
        raise PipelineError("GitHub publication could not verify branch head", [branch])
    return head


def _write_commit(api: Any, item: dict, identity: dict, blobs: set[str]) -> None:
    tree = item["tree"]
    tree_sha = changeset.tree_sha(tree)
    entries = []
    for path, content in sorted(tree.items()):
        sha = changeset.blob_sha(content)
        if sha not in blobs:
            blob = _object(api, "POST", "git/blobs", 201, {
                "content": base64.b64encode(content).decode("ascii"), "encoding": "base64",
            })
            if blob.get("sha") != sha:
                raise PipelineError("GitHub blob differs from evaluated bytes", [path])
            blobs.add(sha)
        entries.append({"path": path, "mode": "100644", "type": "blob", "sha": sha})
    result = _object(api, "POST", "git/trees", 201, {"tree": entries})
    if result.get("sha") != tree_sha:
        raise PipelineError("GitHub tree differs from evaluated tree")
    result = _object(api, "POST", "git/commits", 201, {
        "message": item["message"], "tree": tree_sha, "parents": [item["parent"]],
        "author": identity, "committer": identity,
    })
    if result.get("sha") != item["sha"]:
        raise PipelineError("GitHub commit differs from evaluated commit")


def publish_branch(ctx: Context, api: Any, expected_published_head: str | None) -> str:
    """Publish only the approved candidate branch via create or fast-forward."""
    ctx.check_budget()
    auth = _artifact(ctx, "authorization.json")
    task = _load(ctx)
    active = ctx.book.active_task()
    if (api.repository != ctx.project["repository"] or not task.authorization.executable
            or "publish_branch" not in task.authorization.operations
            or not active or active.get("task_id") != ctx.task_id
            or active.get("authorization_digest") != task.authorization.authorization_digest
            or ctx.book.is_revoked(auth["nonce"]) or auth["policy_digest"] != policy_digest()
            or parse_time(ctx.clock()) >= parse_time(auth["expires_at"])
            or not ctx.authority.verify(auth).authenticated):
        raise PipelineError("candidate publication lacks current authority")
    plan = publication_plan(ctx)
    target = ctx.spec["base_branch"]
    branch = plan["branch"]
    if not re.fullmatch(r"factory/[a-z0-9][a-z0-9-]*", branch) or branch == target:
        raise PipelineError("invalid candidate publication branch")
    # FAST/STANDARD: a moved base was already revalidated for this stage (cloud._tree
    # drift check), and the pull request merges onto the current main.
    if ctx.execution_profile == "strict" and _head(api, target) != plan["base_sha"]:
        raise PipelineError("base branch changed before publication")
    base = _object(api, "GET", f"git/commits/{plan['base_sha']}", 200)
    if base.get("tree", {}).get("sha") != changeset.tree_sha(ctx.base_tree):
        raise PipelineError("local base tree differs from the authorized GitHub base")
    chain = [{"tree": plan["tests_tree"], "sha": plan["tests_sha"], "parent": plan["base_sha"],
              "message": plan["tests_message"]}, *plan["candidates"]]
    ancestors = {item["sha"] for item in chain[:-1]}
    if expected_published_head is not None and expected_published_head not in ancestors:
        raise PipelineError("expected publication head is outside the evaluated history")
    remote_head = _head(api, branch)
    intent = ctx.book.publication_intent(auth["nonce"])
    recovering = (remote_head == plan["candidate_sha"]
                  and intent == {"task_id": ctx.task_id, "branch": branch, "head": remote_head})
    if remote_head != expected_published_head and not recovering:
        raise PipelineError("candidate branch changed before publication")
    name, email = changeset.AUTHOR
    timestamp = datetime.fromtimestamp(plan["timestamp"], timezone.utc)
    identity = {"name": name, "email": email, "date": timestamp.strftime("%Y-%m-%dT%H:%M:%SZ")}
    # Hosted publication uses Git pack transport, not one REST request per file.
    # Legacy test doubles retain their in-memory Git Data simulation.
    transport_context = for_api(api) if isinstance(api, GitHubAPI) else nullcontext(None)
    with transport_context as transport:
        if transport is not None:
            if transport.prepare(plan["base_sha"], ctx.base_tree, chain, plan["timestamp"]) != plan["candidate_sha"]:
                raise PipelineError("Git candidate differs from the publication plan")
        else:
            blobs: set[str] = set()
            for item in chain:
                _write_commit(api, item, identity, blobs)
        if (_head(api, target) != plan["base_sha"] or _head(api, branch) != remote_head
                or _load(ctx) != task or ctx.book.is_revoked(auth["nonce"])
                or parse_time(ctx.clock()) >= parse_time(auth["expires_at"])
                or not ctx.authority.verify(auth).authenticated):
            raise PipelineError("task or branch changed while constructing Git objects")
        ref = f"refs/heads/{branch}"
        head = plan["candidate_sha"]
        ctx.check_budget()
        ctx.book.claim_publication(auth["nonce"], ctx.task_id, digest(auth), branch, head, task.state)
        if not recovering:
            if transport is not None:
                transport.push(branch, expected_published_head, head)
            elif expected_published_head is None:
                _object(api, "POST", "git/refs", 201, {"ref": ref, "sha": head})
            else:
                _object(api, "PATCH", f"git/{ref}", 200, {"sha": head, "force": False})
        commit = _object(api, "GET", f"git/commits/{head}", 200)
        errors = verify_publication(plan, _head(api, branch), commit.get("tree", {}).get("sha"))
        if errors:
            raise PipelineError("published tree or head verification failed", errors)
        ctx.book.finish_publication(auth["nonce"], ctx.task_id, branch, head)
        return head
