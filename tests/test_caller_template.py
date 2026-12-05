"""v1.1.0 caller workflow template: job graph, credential isolation and relays.

actionlint validates the generated workflow (syntax, expressions and the
reusable-workflow inputs, secrets and outputs) before a deployment; these
checks pin the security-relevant structure of the template itself.
"""
import re
import unittest
from pathlib import Path

TEMPLATE = Path(__file__).resolve().parents[1] / "docs" / "templates" / "factory-project-v1.1.yml"


def jobs(text):
    """Map job name to its text block (top-level keys under `jobs:`)."""
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"\n  (?=[a-z][a-z0-9-]*:\n)", "\n" + body)
    return {part.split(":", 1)[0].strip(): part for part in parts if part.strip() and not part.lstrip().startswith("#")}


class CallerTemplateTests(unittest.TestCase):
    def setUp(self):
        self.text = TEMPLATE.read_text(encoding="utf-8")
        self.jobs = jobs(self.text)

    def test_causal_stage_order(self):
        chain = [("tester", "authorize"), ("red", "tester"), ("developer", "red"), ("verify", "developer"),
                 ("conclude", "verify"), ("continue", "conclude"), ("next-task", "conclude")]
        for job, previous in chain:
            with self.subTest(job=job):
                self.assertRegex(self.jobs[job], rf"needs: \[route, {previous}\]")
        self.assertIn("inputs.wave == 'attempt-1'", self.jobs["authorize"])
        self.assertIn("inputs.wave != 'attempt-1' && needs.red.result == 'skipped'", self.jobs["developer"])

    def test_each_stage_receives_only_its_credentials(self):
        allowed = {"schedule": {"app_key"}, "cancel": {"app_key"}, "authorize": {"app_key"},
                   "tester": {"app_key", "opencode"}, "red": {"app_key"}, "developer": {"app_key", "claude"},
                   "verify": {"app_key"}, "conclude": {"app_key"}}
        for job, secrets in allowed.items():
            with self.subTest(job=job):
                block = self.jobs[job].split("secrets:", 1)[1]
                self.assertEqual(set(re.findall(r"\n      ([a-z_]+): \$\{\{ secrets\.", block)), secrets)
        self.assertNotRegex(self.text, r"(?m)^\s+secrets: inherit")

    def test_relays_run_no_engine_code_and_get_no_secret(self):
        for job in ("resume-after-codex", "schedule-relay", "continue", "next-task"):
            with self.subTest(job=job):
                block = self.jobs[job]
                self.assertNotIn("secrets.", block)
                self.assertNotIn("actions/checkout", block)
                self.assertNotIn("uses:", block)
                self.assertIn("--ref factory-control", block)
        self.assertIn("chatgpt-codex-connector[bot]", self.jobs["resume-after-codex"])
        self.assertIn("performed_via_github_app.slug == 'chatgpt-codex-connector'", self.jobs["resume-after-codex"])
        self.assertIn("pull_request_target:", self.text)
        self.assertNotIn("\n  pull_request:", self.text)

    def test_factory_runs_only_from_the_control_ref(self):
        self.assertIn("github.ref == 'refs/heads/factory-control'", self.jobs["route"])
        self.assertIn("github.actor == 'github-actions[bot]'", self.jobs["route"])
        self.assertIn("permissions: {}", self.text)
        self.assertEqual(len(re.findall(r"@REPLACE_WITH_REVIEWED_FULL_SHA", self.text)), 9)


if __name__ == "__main__":
    unittest.main()


ENGINE = Path(__file__).resolve().parents[1] / ".github" / "workflows"


class DispatchPermissionTests(unittest.TestCase):
    """Only the scheduler and the shell relays may dispatch runs (actions: write); no agent stage can."""

    def test_only_dispatchers_hold_actions_write(self):
        text = TEMPLATE.read_text(encoding="utf-8")
        found = {name for name, block in jobs(text).items() if "actions: write" in block}
        self.assertEqual(found, {"resume-after-codex", "schedule-relay", "schedule", "continue", "next-task"})
        self.assertIn("factory-schedule.yml@", jobs(text)["schedule"])
        for name in ("authorize", "tester", "red", "developer", "verify", "conclude", "cancel"):
            with self.subTest(job=name):
                self.assertIn("factory-stage.yml@", jobs(text)[name])
                self.assertIn("actions: read", jobs(text)[name])

    def test_engine_workflows_match_the_split(self):
        stage = (ENGINE / "factory-stage.yml").read_text(encoding="utf-8")
        schedule = (ENGINE / "factory-schedule.yml").read_text(encoding="utf-8")
        self.assertIn("      actions: read\n", stage)
        self.assertNotIn("actions: write", stage)
        self.assertIn("      actions: write\n", schedule)
        for credential in ("opencode", "claude", "OPENCODE_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"):
            self.assertNotIn(credential, schedule)
        self.assertIn("FACTORY_STAGE: schedule", schedule)
        self.assertIn("FACTORY_ENGINE_WORKFLOW: .github/workflows/factory-schedule.yml", schedule)

    def test_scheduler_stage_and_dispatch_workflow_are_bound(self):
        import os
        from unittest import mock
        from factory_pipeline import PipelineError, cloud
        base = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "example-owner/factory-sandbox",
                "FACTORY_ENGINE_REPOSITORY": "example-owner/engine", "FACTORY_ENGINE_SHA": "e" * 40,
                "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR": "example-owner", "FACTORY_PILOT_COMMENT_ID": "501",
                "GITHUB_SHA": "a" * 40, "FACTORY_RUNNER": "schedule"}
        cases = ((".github/workflows/factory-stage.yml", "schedule", "dedicated scheduler workflow"),
                 (".github/workflows/factory-schedule.yml", "developer", "dedicated scheduler workflow"),
                 (".github/workflows/factory-schedule.yml", "schedule", "reached credentials"),
                 (".github/workflows/factory-stage.yml", "developer", "reached credentials"))
        for workflow, stage, outcome in cases:
            env = {**base, "FACTORY_ENGINE_WORKFLOW": workflow, "FACTORY_STAGE": stage}
            with self.subTest(workflow=workflow, stage=stage), mock.patch.dict(os.environ, env), \
                    mock.patch.object(cloud, "installation_api", side_effect=RuntimeError("reached credentials")), \
                    self.assertRaisesRegex((PipelineError, RuntimeError), outcome):
                cloud.main()
