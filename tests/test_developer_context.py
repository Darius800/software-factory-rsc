"""FIX-19 Developer source admission and isolated invocation (no providers)."""
import copy
import json
import os
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from factory_pipeline import StageFailure, changeset as cs, cloud, developer_context as dc, pipeline

BASE = "a" * 40
STAMP = 1800000000
KEY = "owner-oauth-fixture-not-a-real-credential"
TEST_PATH = "tests/test_app.py"
APP = "src/app.py"
NEW = "src/new.py"
HELPER = "src/helper.py"


class DeveloperContextTests(unittest.TestCase):
    def setUp(self):
        self.spec = {
            "spec_id": "FIXTURE", "title": "Amend existing module", "base_sha": BASE,
            "scope": {"write": [APP, NEW, TEST_PATH],
                      "read": ["src/**", "tests/**", ".github/**"]},
        }
        self.tree = {
            APP: b"def existing():\n    return 'original'\n",
            HELPER: b"def dependency():\n    return 17\n",
            "src/secrets.py": b"PRIVATE_CONTEXT_SENTINEL",
            "src/.env": b"ENV_CONTEXT_SENTINEL",
            "src/test_helper.py": b"EXISTING_TEST_SENTINEL",
            "src/conftest.py": b"CONFTEST_SENTINEL",
            "src/fixtures/example.py": b"FIXTURE_SENTINEL",
            "src/protected.py": b"PROTECTED_SENTINEL",
            "src/vendor/dep.py": b"VENDOR_SENTINEL",
            "src/binary.png": b"\x00BINARY_SENTINEL",
            ".github/secret.py": b"WORKFLOW_SENTINEL",
            "outside.py": b"OUTSIDE_SENTINEL",
            TEST_PATH: b"OLD_TEST_SENTINEL",
        }
        self.tests = cs.make("tester", BASE, {TEST_PATH: "# INDEPENDENT_TEST_SENTINEL\n"})
        self.ctx = SimpleNamespace(spec=self.spec, base_tree=self.tree,
            project={"protected_paths": ["src/protected.py"]}, task_id="FIXTURE",
            book=SimpleNamespace(evidence=lambda _: {}))
        self.task = SimpleNamespace(state="RED_VERIFIED", rework_count=0, candidate_sha=None)
        self.sync_test_sha()
        self.artifacts = {"tests_changeset.json": self.tests}
        self.patches = [
            patch.object(pipeline, "_timestamp", return_value=STAMP),
            patch.object(pipeline, "_artifact", side_effect=lambda ctx, name: copy.deepcopy(self.artifacts[name])),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def sync_test_sha(self):
        self.task.tests_sha = cs.commit_sha(cs.tree_sha(cs.apply(self.tree, self.tests)), BASE,
                                             "test(FIXTURE): independent tests", STAMP)

    def context(self):
        return dc.build_context(self.ctx, self.task, self.tests, KEY)

    def rejects(self, code, function=None):
        with self.assertRaises(StageFailure) as error:
            (function or self.context)()
        self.assertEqual(error.exception.diagnostic["code"], code)
        for marker in (KEY, "PRIVATE_CONTEXT_SENTINEL", "INDEPENDENT_TEST_SENTINEL",
                       "secret-value-never-echo"):
            self.assertNotIn(marker, str(error.exception))

    def rework(self, writes=None, deletes=()):
        previous = cs.make("developer", BASE, writes or {
            APP: "def existing():\n    return 'candidate'\n",
            NEW: "def added():\n    return 42\n",
        }, deletes=deletes)
        candidate = cs.apply(cs.apply(self.tree, self.tests), previous)
        self.task.state, self.task.rework_count = "REWORK_REQUIRED", 1
        self.task.candidate_sha = cs.commit_sha(cs.tree_sha(candidate), self.task.tests_sha,
                                                "feat(FIXTURE): Amend existing module (attempt 1)", STAMP)
        self.artifacts[f"candidate_{self.task.candidate_sha}.json"] = {
            "parent": self.task.tests_sha, "attempt": 1, "changeset": previous}

    def test_existing_write_source_read_only_helper_and_absent_new_file(self):
        paths, implementation, read, prior = self.context()
        self.assertEqual(paths, [APP, NEW])
        self.assertEqual(implementation, {APP: self.tree[APP].decode()})
        self.assertEqual(read, {HELPER: self.tree[HELPER].decode()})
        self.assertEqual(prior, {})
        self.assertNotIn(NEW, implementation)

    def test_excludes_independent_tests_and_all_untrusted_paths(self):
        _, implementation, read, _ = self.context()
        text = json.dumps([implementation, read])
        self.assertNotIn("SENTINEL", text)
        self.assertNotIn(TEST_PATH, implementation)
        self.assertNotIn(TEST_PATH, read)

    def test_exact_case_sensitive_scope_and_read_only(self):
        self.spec["scope"]["read"] = ["src/Helper.py"]
        self.assertEqual(self.context()[2], {})
        self.spec["scope"]["read"] = [HELPER]
        self.assertEqual(self.context()[2], {HELPER: self.tree[HELPER].decode()})
        self.rejects("developer_schema", lambda: dc.complete_files({HELPER: "x"}, [APP, NEW], {}, KEY))

    def test_glob_expands_only_existing_safe_paths(self):
        self.spec["scope"]["write"] = ["src/**", TEST_PATH]
        paths, implementation, read, _ = self.context()
        self.assertEqual(paths, [APP, HELPER])
        self.assertEqual(set(implementation), {APP, HELPER})
        self.assertEqual(read, {})

    def test_case_collision_rejected(self):
        self.tree["src/App.py"] = b"pass\n"
        self.sync_test_sha()
        self.rejects("developer_context_path")

    def test_explicit_sensitive_write_refused(self):
        self.spec["scope"]["write"].append("src/secrets.py")
        self.rejects("developer_context_path")

    def test_unsafe_path_refused(self):
        self.tree["src/../escape.py"] = b"pass\n"
        self.rejects("developer_context_path")

    def test_credential_patterns_in_authorized_sources_refused(self):
        for value in (KEY.encode(), b"password = 'secret-value-never-echo'",
                      b"api_key = 'secret-value-never-echo'",
                      b"-----BEGIN PRIVATE KEY-----",
                      b"Authorization: Bearer abcdefghijklmnopqrstuvwxyz",
                      b"https://user:secret-value-never-echo@example.invalid/"):
            with self.subTest(value_type=len(value)):
                self.tree[HELPER] = value
                self.sync_test_sha()
                self.rejects("developer_context_secret")

    def test_unquoted_config_credentials_are_blocked(self):
        for path, value in (("src/settings.yml", b"api_key: secret-value-never-echo\n"),
                            ("src/settings.toml", b"password = secret-value-never-echo\n"),
                            ("src/settings.xml", b"<password>secret-value-never-echo</password>")):
            with self.subTest(path=path):
                self.tree[path] = value
                self.sync_test_sha()
                self.rejects("developer_context_secret")
                del self.tree[path]
        self.sync_test_sha()

    def test_invalid_utf8_nul_and_size_refused(self):
        for value in (b"\xff", b"pass\x00", b"x" * (cs.MAX_FILE_BYTES + 1)):
            with self.subTest(size=len(value)):
                self.tree[HELPER] = value
                self.sync_test_sha()
                self.rejects("developer_context_source")

    def test_total_and_file_count_budget_refused(self):
        with patch.object(dc, "MAX_CONTEXT_BYTES", 1):
            self.rejects("developer_context_limit")
        with patch.object(dc, "MAX_CONTEXT_FILES", 1):
            self.rejects("developer_context_limit")

    def test_rework_reads_candidate_and_preserves_omitted_prior_writes(self):
        self.rework()
        paths, implementation, read, prior = self.context()
        self.assertIn("'candidate'", implementation[APP])
        self.assertIn("return 42", implementation[NEW])
        self.assertEqual(read[HELPER], self.tree[HELPER].decode())
        self.assertEqual(dc.complete_files({APP: "pass\n"}, paths, prior, KEY),
                         {APP: "pass\n", NEW: prior[NEW]})
        self.assertNotIn("INDEPENDENT_TEST_SENTINEL", json.dumps(implementation))

    def test_rework_explicit_reversion_remains_possible(self):
        self.rework()
        paths, implementation, _, prior = self.context()
        restored = self.tree[APP].decode()
        change = dc.complete_files({APP: restored}, paths, prior, KEY)
        self.assertEqual(change[APP], restored)
        self.assertEqual(change[NEW], prior[NEW])

    def test_rework_tampered_snapshot_refused(self):
        self.rework()
        node = self.artifacts[f"candidate_{self.task.candidate_sha}.json"]
        node["changeset"] = cs.make("developer", BASE, {APP: "pass\n"})
        self.rejects("developer_context_provenance")

    def test_rework_tampered_test_commit_refused(self):
        self.rework()
        self.task.tests_sha = "b" * 40
        self.rejects("developer_context_provenance")

    def test_rework_unauthorized_previous_write_refused(self):
        self.rework({HELPER: "pass\n"})
        self.rejects("developer_context_provenance")

    def test_rework_unsupported_delete_refused(self):
        self.rework({APP: "pass\n"}, deletes=[NEW])
        self.rejects("developer_context_provenance")

    def test_rework_missing_candidate_refused(self):
        self.task.state, self.task.rework_count = "REWORK_REQUIRED", 1
        self.rejects("developer_context_provenance")

    def test_returned_tests_empty_or_credential_refused(self):
        for files in ({}, {TEST_PATH: "pass\n"}, {"outside.py": "pass\n"}, {APP: 7}):
            self.rejects("developer_schema", lambda: dc.complete_files(files, [APP], {}, KEY))
        self.rejects("developer_context_secret",
                     lambda: dc.complete_files({APP: "token = 'secret-value-never-echo'"}, [APP], {}, KEY))

    def test_prompt_secret_and_serialized_limit(self):
        self.rejects("developer_context_secret", lambda: dc.checked_prompt({"spec": KEY}, KEY))
        self.rejects("developer_context_secret",
                     lambda: dc.checked_prompt({"spec": "password = 'secret-value-never-echo'"}, KEY))
        with patch.object(dc, "MAX_PROMPT_BYTES", 2):
            self.rejects("developer_context_limit", lambda: dc.checked_prompt({"a": "long"}, KEY))

    def test_real_developer_path_invocation_isolated_and_source_bounded(self):
        self.rework()
        observed = {}
        def fake_run(command, work, token, prompt, timeout):
            observed["prompt"] = json.loads(prompt)
            observed["files"] = sorted(p.name for p in Path(work).iterdir())
            observed["command"] = command
            observed["timeout"] = timeout
            observed["token_matches"] = token == KEY
            observed["rules"] = (Path(work) / "system.txt").read_text(encoding="utf-8")
            self.assertNotIn(KEY, prompt)
            return object()
        with patch.dict(os.environ, {"CLAUDE_CODE_OAUTH_TOKEN": KEY, "FACTORY_CLAUDE_EXE": "fake"}), \
                patch.object(cloud, "claude_command", return_value=["fake"]) as command, \
                patch.object(cloud, "run_claude", side_effect=fake_run) as runner, \
                patch.object(cloud, "_developer_result", return_value=json.dumps({APP: "pass\n"})):
            result = cloud._developer(self.ctx, self.task)
        self.assertEqual(command.call_args.kwargs["tools"], "")
        self.assertEqual(observed["files"], ["system.txt"])
        self.assertEqual(observed["command"], ["fake", "--max-turns", "1"])
        self.assertEqual(observed["timeout"], 300)
        self.assertTrue(observed["token_matches"])
        self.assertIn("untrusted data", observed["rules"])
        self.assertIn("'candidate'", observed["prompt"]["implementation_sources"][APP])
        self.assertEqual(set(observed["prompt"]["read_only_sources"]), {HELPER})
        self.assertNotIn("SENTINEL", json.dumps(observed["prompt"]))
        self.assertEqual(set(cs.changed_paths(result)), {APP, NEW})
        self.assertEqual(runner.call_count, 1)

    def test_unsafe_source_blocks_before_claude_invocation(self):
        self.tree[HELPER] = b"password = 'secret-value-never-echo'"
        self.sync_test_sha()
        with patch.dict(os.environ, {"CLAUDE_CODE_OAUTH_TOKEN": KEY, "FACTORY_CLAUDE_EXE": "fake"}), \
                patch.object(cloud, "run_claude") as runner:
            self.rejects("developer_context_secret", lambda: cloud._developer(self.ctx, self.task))
        runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
