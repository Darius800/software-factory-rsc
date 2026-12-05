"""Batch tasks on a live base: the effective specification reaches every DelegatedAuthority.

Hosted pilot defect (Sandbox run 47550697988): the derived authorization was
built from the live-base specification, but the authority rebuilt inside the
authorize transaction used the registered specification (old base), so the
verification failed with "authorizer not authenticated".
"""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from factory_governance.canonical import digest  # noqa: E402
from factory_governance.delegation import spec_content_digest  # noqa: E402
from factory_governance.policy import policy_digest  # noqa: E402
from factory_pipeline.delegated import DelegatedAuthority  # noqa: E402
from factory_state import StateError  # noqa: E402
from factory_state.delegation import delegation_comment  # noqa: E402
from factory_state.ledger import StateBook  # noqa: E402
from test_pipeline import OWNER, Harness  # noqa: E402

CLOUD = Path(__file__).resolve().parents[1] / "factory_pipeline" / "cloud.py"


class LiveSpecAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.addCleanup(self.h.close)
        project, spec = self.h.project, self.h.spec
        self.grant = {
            "schema_version": "factory.delegation/v1", "owner": OWNER, "repository": project["repository"],
            "branch": project["authorized_branch"], "project_digest": digest(project),
            "policy_digest": policy_digest(), "nonce": "G" * 32, "issued_at": "2026-11-27T11:00:00Z",
            "expires_at": "2026-12-01T11:00:00Z",
            "operations": ["generate_tests", "implement", "verify", "review", "publish_branch"],
            "write_scope": list(spec["scope"]["write"]),
            "budget": {"max_tasks": 3, "max_agent_invocations_per_task": 3, "max_minutes_per_run": 60,
                       "max_runs_per_day": 12},
            "specs": [{"spec_id": spec["spec_id"], "content_digest": spec_content_digest(spec)}], "issue": 1}
        url = f"https://api.github.com/repos/{project['repository']}/issues/1"
        comment = {"id": 42, "issue_url": url, "user": {"login": OWNER, "type": "User"},
                   "author_association": "OWNER", "performed_via_github_app": None,
                   "created_at": "2026-11-27T11:10:00Z", "updated_at": "2026-11-27T11:10:00Z",
                   "body": delegation_comment(self.grant)}

        class API:
            repository = project["repository"]

            def request(self, method, path, body=None):
                if path == "issues/comments/42":
                    return 200, comment
                if path == "issues/1":
                    return 200, {"url": url, "number": 1, "state": "open"}
                return 404, None
        self.api = API()
        self.registered = type("Registered", (), {"project": project, "spec": spec, "owner": OWNER})()
        self.live = {**spec, "base_sha": "f" * 40}

    def authority(self, spec=None):
        return DelegatedAuthority(self.api, self.registered, self.h.book, "SBX-0001-42", 42, self.grant, spec=spec)

    def test_defect_reproduced_an_authority_on_the_registered_spec_rejects_the_live_authorization(self):
        auth = self.authority(self.live).authorization("2026-11-27T12:00:00Z")
        self.assertEqual(auth["base_sha"], "f" * 40)
        self.assertFalse(self.authority().verify(auth).authenticated)          # RED path (pre-fix)
        self.assertTrue(self.authority(self.live).verify(auth).authenticated)  # GREEN path

    def test_every_cloud_construction_passes_the_effective_spec(self):
        source = CLOUD.read_text(encoding="utf-8")
        calls = re.findall(r"DelegatedAuthority\((.*?)\)\n", source, re.S)
        self.assertGreaterEqual(len(calls), 4)
        for call in calls:
            with self.subTest(call=call[:60]):
                self.assertIn("spec=", call)


class OrphanReservationTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.addCleanup(self.h.close)
        self.book = self.h.book
        self.grant = "sha256:" + "a" * 64

    def test_a_claimed_reservation_without_task_or_lock_is_replaced_once_stale(self):
        self.book.reserve_dispatch("SBX-0004-900", "slugify", self.grant, "100")
        self.book.claim_dispatch("SBX-0004-900", "slugify", self.grant, "200", "100")   # authorize then failed
        with self.assertRaisesRegex(StateError, "already reserved"):
            self.book.reserve_dispatch("SBX-0004-900", "slugify", self.grant, "101")
        later = StateBook(self.book.store, self.book.repository, lambda: "2026-11-27T13:00:01Z")
        later.reserve_dispatch("SBX-0004-900", "slugify", self.grant, "101")
        later.claim_dispatch("SBX-0004-900", "slugify", self.grant, "201", "101")
        self.assertEqual(later.continuation_runs("SBX-0004-900"), frozenset({"201"}))

    def test_a_started_or_locked_task_is_never_replaced(self):
        self.book.reserve_dispatch("SBX-0001-1", "email-normalization", self.grant, "100")
        self.book.claim_dispatch("SBX-0001-1", "email-normalization", self.grant, "200", "100")
        self.book.reserve("N" * 32, "SBX-0001-1", "sha256:" + "c" * 64)              # lock held
        later = StateBook(self.book.store, self.book.repository, lambda: "2026-11-27T14:00:00Z")
        with self.assertRaisesRegex(StateError, "another task is active"):
            later.reserve_dispatch("SBX-0001-1", "email-normalization", self.grant, "101")


if __name__ == "__main__":
    unittest.main()
