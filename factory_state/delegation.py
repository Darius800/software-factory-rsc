"""Durable delegation quota primitives, not an executable authority.

Only trusted Core code may use this store. Owner authentication and controller
integration are deliberately separate. A reservation does not permit dispatch.
"""

import re
from factory_governance.authorization import parse_time
from factory_governance.canonical import canonical_bytes, digest, load_strict
from factory_governance.delegation import validate_delegation
from factory_state import StateError
from factory_state.ledger import nonce_key, _json


class DelegationQuota:
    def __init__(self, book):
        self.book = book

    def reserve(self, grant, project, *, task_id, child_nonce, authorization_digest):
        """Atomically consume a task slot, child nonce and repository lock.

        Slots are never refunded. Daily counts are task admissions, not actual
        workflow runs: separate run and inference accounting is required before
        any live delegation can be enabled.
        """
        if (not isinstance(task_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", task_id)
                or not isinstance(child_nonce, str) or not re.fullmatch(r"[A-Za-z0-9_-]{22,128}", child_nonce)
                or not isinstance(authorization_digest, str)
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", authorization_digest)):
            raise StateError("invalid delegation reservation identifiers")
        if grant["repository"] != self.book.repository or child_nonce == grant["nonce"]:
            raise StateError("delegation reservation repository or nonce mismatch")
        root = "delegations/" + nonce_key(grant["nonce"])
        key = nonce_key(child_nonce)

        def build(files):
            now = parse_time(self.book.clock())
            binding = validate_delegation(grant, project, now=now)
            if root + "/revoked.json" in files:
                raise StateError("delegation revoked")
            prior = files.get(root + "/grant.json")
            record = {"digest": binding, "repository": self.book.repository}
            if prior is not None and load_strict(prior) != record:
                raise StateError("delegation nonce already bound")
            if (f"nonces/{key}.json" in files or root + f"/tasks/{task_id}.json" in files
                    or f"tasks/{task_id}/audit.jsonl" in files):
                raise StateError("delegation task replay")
            if f"revoked/{key}.json" in files:
                raise StateError("child authorization revoked")
            if "locks/active-task.json" in files:
                raise StateError("another task is active in this repository")
            prefix = root + "/tasks/"
            rows = [load_strict(v) for p, v in files.items() if p.startswith(prefix)]
            day = now.strftime("%Y-%m-%d")
            if len(rows) >= grant["budget"]["max_tasks"]:
                raise StateError("delegation task quota exhausted")
            if sum(row["day"] == day for row in rows) >= grant["budget"]["max_runs_per_day"]:
                raise StateError("delegation daily admission quota exhausted")
            at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            lock = {"task_id": task_id, "authorization_digest": authorization_digest,
                    "repository": self.book.repository, "at": at}
            admission = {"task_id": task_id, "child_key": key, "day": day,
                         "authorization_digest": authorization_digest,
                         "grant_digest": binding}
            return {root + "/grant.json": _json(record),
                    prefix + task_id + ".json": _json(admission),
                    f"delegated/{key}.json": _json({"grant_key": nonce_key(grant["nonce"])}),
                    f"nonces/{key}.json": _json(lock),
                    "locks/active-task.json": _json(lock),
                    **self.book._audit_changes(files, task_id, "delegation_reserved", admission)}

        return self.book._update(build, "factory: reserve delegated task quota")

    def revoke(self, grant_nonce, *, owner, reason):
        """Record irreversible revocation; caller must authenticate the owner.

        This prevents future admissions, not yet live-stage dispatch. Existing
        publication intents cannot be undone by this primitive.
        """
        if not isinstance(grant_nonce, str) or not re.fullmatch(r"[A-Za-z0-9_-]{22,128}", grant_nonce):
            raise StateError("invalid delegation nonce")
        path = "delegations/" + nonce_key(grant_nonce) + "/revoked.json"

        def build(files):
            if path in files:
                return {}
            return {path: _json({"by": owner, "reason": reason, "at": self.book.clock()})}

        return self.book._update(build, "factory: revoke delegation admissions")


def delegation_comment(grant):
    """Exact owner-authored text; no Markdown normalization or loose parsing."""
    return "factory-delegation/v1\n" + canonical_bytes(grant).decode("utf-8")


def authenticate_grant(api, grant, project, *, owner, issue, comment_id, now):
    """Read the original owner grant. Does not reserve quotas or dispatch."""
    binding = validate_delegation(grant, project, now=now)
    if (api.repository != grant["repository"] or owner != grant["owner"]
            or type(issue) is not int or issue < 1
            or type(comment_id) is not int or comment_id < 1):
        raise StateError("delegation attestation identity mismatch")
    status, comment = api.request("GET", f"issues/comments/{comment_id}")
    if status != 200 or not isinstance(comment, dict):
        raise StateError("delegation comment unavailable")
    user = comment.get("user") or {}
    expected_url = f"https://api.github.com/repos/{api.repository}/issues/{issue}"
    created = comment.get("created_at")
    if (comment.get("id") != comment_id or comment.get("issue_url") != expected_url
            or user.get("login") != owner or user.get("type") != "User"
            or comment.get("author_association") != "OWNER"
            or comment.get("performed_via_github_app") is not None
            or not isinstance(created, str) or created != comment.get("updated_at")
            or comment.get("body") != delegation_comment(grant)):
        raise StateError("delegation comment is not the exact direct owner grant")
    try:
        if not parse_time(grant["issued_at"]) <= parse_time(created) <= now:
            raise StateError("delegation comment outside validity window")
    except ValueError as exc:
        raise StateError("invalid delegation comment timestamp") from exc
    status, source = api.request("GET", f"issues/{issue}")
    if (status != 200 or not isinstance(source, dict) or source.get("number") != issue
            or source.get("state") != "open" or "pull_request" in source
            or source.get("url") != expected_url):
        raise StateError("delegation source must be the exact open issue")
    return {"grant_digest": binding, "repository": api.repository,
            "issue": issue, "comment_id": comment_id, "owner": owner}
