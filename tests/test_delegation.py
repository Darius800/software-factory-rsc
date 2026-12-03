"""Offline tests: grant validation is not evidence of authenticated delegation."""
import copy
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from factory_governance import GovernanceError
from factory_governance.canonical import digest
from factory_governance.delegation import validate_delegation
from factory_governance.policy import policy_digest

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 29, 12, tzinfo=timezone.utc)


class DelegationTests(unittest.TestCase):
    def setUp(self):
        self.project = json.loads((ROOT / "factory_pipeline/projects/sandbox.json").read_text())
        self.grant = {
            "schema_version": "factory.delegation/v1",
            "owner": "example-owner", "repository": self.project["repository"],
            "branch": "main", "project_digest": digest(self.project),
            "policy_digest": policy_digest(), "nonce": "n" * 32,
            "issued_at": "2026-11-29T00:00:00Z", "expires_at": "2026-12-01T00:00:00Z",
            "operations": ["implement", "verify"], "write_scope": ["src/**"],
            "budget": {"max_tasks": 5, "max_agent_invocations_per_task": 4,
                       "max_minutes_per_run": 20, "max_runs_per_day": 3},
        }

    def test_valid_contract_only(self):
        self.assertEqual(validate_delegation(self.grant, self.project, now=NOW), digest(self.grant))

    def test_refuses_escalation_and_expiry(self):
        for change in (
            {"operations": ["merge"]}, {"owner": "another-user"},
            {"repository": "example-owner/other"}, {"branch": "other"},
            {"policy_digest": "sha256:" + "0" * 64},
            {"project_digest": "sha256:" + "0" * 64},
            {"expires_at": "2026-11-29T01:00:00Z"},
            {"expires_at": "2027-01-01T00:00:00Z"},
            {"write_scope": [".github/**"]}, {"write_scope": ["**"]},
            {"operations": ["verify", "verify"]},
            {"approved": True},
        ):
            with self.subTest(change=change), self.assertRaises(GovernanceError):
                validate_delegation({**self.grant, **change}, self.project, now=NOW)
        bad = copy.deepcopy(self.grant)
        bad["budget"]["max_tasks"] = 101
        with self.assertRaises(GovernanceError):
            validate_delegation(bad, self.project, now=NOW)
        project = copy.deepcopy(self.project)
        project["budget"]["max_runs_per_day"] = 1
        bad = {**self.grant, "project_digest": digest(project)}
        with self.assertRaises(GovernanceError):
            validate_delegation(bad, project, now=NOW)

    def test_optional_project_output_cap_is_inherited_not_required_in_grant(self):
        project = json.loads((ROOT / "tests/fixtures/governance/generic/project.json").read_text())
        grant = copy.deepcopy(self.grant)
        grant.update({"repository": project["repository"], "branch": project["authorized_branch"],
                      "project_digest": digest(project), "write_scope": ["src/**"]})
        project["budget"]["max_output_tokens_per_invocation"] = 32000
        grant["project_digest"] = digest(project)
        self.assertNotIn("max_output_tokens_per_invocation", grant["budget"])
        self.assertEqual(validate_delegation(grant, project, now=NOW), digest(grant))


    def test_durable_quota_reservation_and_revocation(self):
        import tempfile
        import subprocess
        from factory_state import StateError
        from factory_state.store import GitRefStore
        from factory_state.ledger import StateBook
        from factory_state.delegation import DelegationQuota
        self.grant["budget"]["max_tasks"] = 2
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q", "--bare", tmp], check=True)
            def fresh():
                return StateBook(GitRefStore(Path(tmp)), self.project["repository"],
                                 lambda: "2026-11-29T12:00:00Z")
            def reserve(book, n):
                return DelegationQuota(book).reserve(
                    self.grant, self.project, task_id=f"t{n}", child_nonce=str(n) * 32,
                    authorization_digest="sha256:" + "a" * 64)
            book = fresh()
            reserve(book, 1)
            with self.assertRaisesRegex(StateError, "another task"):
                reserve(fresh(), 2)
            book.release("t1", "CANCELLED")
            with self.assertRaisesRegex(StateError, "replay"):
                reserve(fresh(), 1)
            reserve(fresh(), 2)
            book.release("t2", "BLOCKED")
            with self.assertRaisesRegex(StateError, "quota exhausted"):
                reserve(fresh(), 3)
            self.assertIsNone(book.active_task())
            DelegationQuota(book).revoke(self.grant["nonce"], owner="example-owner", reason="stop")
            with self.assertRaisesRegex(StateError, "revoked"):
                reserve(fresh(), 3)
            self.assertEqual(book.verify_audit("t1"), [])

    def test_delegation_daily_quota_and_immutable_binding(self):
        import tempfile
        import subprocess
        from factory_state import StateError
        from factory_state.store import GitRefStore
        from factory_state.ledger import StateBook
        from factory_state.delegation import DelegationQuota
        self.grant["budget"]["max_runs_per_day"] = 1
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q", "--bare", tmp], check=True)
            book = StateBook(GitRefStore(Path(tmp)), self.project["repository"],
                             lambda: "2026-11-29T12:00:00Z")
            quota = DelegationQuota(book)
            def reserve(n):
                return quota.reserve(self.grant, self.project, task_id=f"t{n}",
                                     child_nonce=str(n) * 32, authorization_digest="sha256:" + "b" * 64)
            reserve(1)
            book.release("t1", "CANCELLED")
            with self.assertRaisesRegex(StateError, "daily admission"):
                reserve(2)
            self.grant["budget"]["max_runs_per_day"] = 2
            with self.assertRaisesRegex(StateError, "already bound"):
                reserve(2)


    def test_direct_owner_grant_attestation(self):
        from factory_state import StateError
        from factory_state.delegation import authenticate_grant, delegation_comment
        repo = self.project["repository"]
        url = f"https://api.github.com/repos/{repo}/issues/1"
        comment = {"id": 42, "issue_url": url,
                   "user": {"login": "example-owner", "type": "User"},
                   "author_association": "OWNER", "performed_via_github_app": None,
                   "created_at": "2026-11-29T01:00:00Z",
                   "updated_at": "2026-11-29T01:00:00Z",
                   "body": delegation_comment(self.grant)}
        source = {"url": url, "number": 1, "state": "open"}

        class API:
            repository = repo
            def request(self, method, path):
                assert method == "GET"
                if path == "issues/comments/42":
                    return 200, comment
                if path == "issues/1":
                    return 200, source
                return 404, None

        def verify():
            return authenticate_grant(API(), self.grant, self.project,
                                      owner="example-owner", issue=1, comment_id=42, now=NOW)
        self.assertEqual(verify()["grant_digest"], digest(self.grant))
        for key, value in (
            ("id", 43), ("body", comment["body"] + "\n"),
            ("user", {"login": "example-owner", "type": "Bot"}),
            ("author_association", "MEMBER"),
            ("performed_via_github_app", {"slug": "agent"}),
            ("issue_url", url + "0"),
            ("updated_at", "2026-11-29T02:00:00Z"),
        ):
            original = comment[key]
            comment[key] = value
            with self.subTest(key=key), self.assertRaises(StateError):
                verify()
            comment[key] = original
        source["state"] = "closed"
        with self.assertRaises(StateError):
            verify()
