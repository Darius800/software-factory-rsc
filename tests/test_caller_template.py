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
        import shutil, tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        registry = Path(tmp.name) / ".factory"
        shutil.copytree(Path(cloud.__file__).parent / "projects", registry)
        base.update(FACTORY_REGISTRY_DIR=str(registry),
                    FACTORY_PROJECT_ID="sandbox",
                    FACTORY_SPEC_KEY="email-normalization")
        for workflow, stage, outcome in cases:
            env = {**base, "FACTORY_ENGINE_WORKFLOW": workflow, "FACTORY_STAGE": stage}
            with self.subTest(workflow=workflow, stage=stage), mock.patch.dict(os.environ, env), \
                    mock.patch.object(cloud, "installation_api", side_effect=RuntimeError("reached credentials")), \
                    self.assertRaisesRegex((PipelineError, RuntimeError), outcome):
                cloud.main()


class GroupedStageContractTests(unittest.TestCase):
    """v1.1.0 grouped jobs (verify = green + security, conclude = review + final) must get
    everything each member stage gets as a separate job.

    Hosted pilot defect (Sandbox run 47562224587): the scanner installation step ran only
    for stage "security", so the grouped "verify" job reached the security stage without
    scanners. A second defect of the same class: the Codex review deferral recognised only
    the "review" runners, not the grouped "conclude" runners.
    """

    SETUP_FOR = {"security": "Install pinned scanners", "developer": "Install pinned Developer provider"}

    def stage_conditions(self):
        text = (ENGINE / "factory-stage.yml").read_text(encoding="utf-8")
        steps = re.findall(r"- name: ([^\n]+)\n((?:        [^\n]*\n)*)", text)
        conditions = {}
        for name, body in steps:
            found = re.search(r"\n?        if: ([^\n]+)", "\n" + body)
            if found:
                conditions[name.strip()] = set(re.findall(r"inputs\.stage == '([a-z]+)'", found.group(1)))
        return conditions

    def test_every_job_stage_gets_the_setup_of_each_member(self):
        from factory_pipeline.cloud import STAGE_GROUPS, STAGES
        conditions = self.stage_conditions()
        for setup in self.SETUP_FOR.values():
            self.assertIn(setup, conditions)
        for job_stage in (*STAGES, *STAGE_GROUPS):
            members = STAGE_GROUPS.get(job_stage, (job_stage,))
            for member in members:
                setup = self.SETUP_FOR.get(member)
                if setup:
                    with self.subTest(job=job_stage, member=member):
                        self.assertIn(job_stage, conditions[setup])

    def test_template_jobs_use_only_stages_the_engine_runs(self):
        from factory_pipeline.cloud import STAGE_GROUPS, STAGES
        stages = set(re.findall(r"\n      stage: ([a-z]+)\n", TEMPLATE.read_text(encoding="utf-8")))
        self.assertEqual(stages, {"cancel", "authorize", "tester", "red", "developer", "verify", "conclude"})
        self.assertLessEqual(stages - {"cancel", "authorize"}, set(STAGES) | set(STAGE_GROUPS))

    def test_codex_deferral_applies_to_review_and_conclude_runners(self):
        from unittest import mock
        from factory_pipeline import StageFailure, cloud
        before = type("Task", (), {"state": "SECURITY_VERIFIED", "candidate_sha": "c" * 40})()
        for runner, deferred in (("attempt-1-review", True), ("attempt-2-review", True),
                                 ("attempt-1-conclude", True), ("attempt-2-conclude", True),
                                 ("attempt-3-conclude", False), ("attempt-1-verify", False)):
            ctx = type("Ctx", (), {"runner": runner})()
            failure = StageFailure("codex_review_pending", "unknown", "pending")
            with self.subTest(runner=runner), \
                    mock.patch.object(cloud.pipeline, "_load", return_value=before), \
                    mock.patch.object(cloud, "_review_authority"), \
                    mock.patch.object(cloud, "advance", side_effect=failure):
                if deferred:
                    self.assertIs(cloud.advance_cloud_stage(ctx, "review", "codex"), before)
                else:
                    with self.assertRaises(StageFailure):
                        cloud.advance_cloud_stage(ctx, "review", "codex")


class LaterWaveJobConditionTests(unittest.TestCase):
    """Hosted simulation defect (simulation run 47570316209): in wave 2 the jobs after the
    developer were skipped, because their upstream authorize, tester and red jobs are skipped
    in later waves and GitHub applies an implicit success() status check. The task stayed in
    SECURITY_VERIFIED with its only follow-up wave spent."""

    def test_every_job_after_the_developer_overrides_the_implicit_success_check(self):
        blocks = jobs(TEMPLATE.read_text(encoding="utf-8"))
        for name in ("developer", "verify", "conclude", "continue", "next-task"):
            with self.subTest(job=name):
                condition = re.split(r"\n    (?:runs-on|permissions|uses):", blocks[name].split("if:", 1)[1])[0]
                self.assertIn("!cancelled()", condition)
                self.assertRegex(condition, r"needs\.[a-z-]+\.result == 'success'")


class GroupedEvidenceProofTests(unittest.TestCase):
    """Hosted simulation defect (simulation run 47571800428): the grouped "conclude" job
    recorded the review evidence and then ran final, which proves every accepted evidence
    against its stage job. The review's own job, the current one, was still in progress,
    so final refused it with "no started trusted runner for the durable stage receipt"."""

    def prove(self, runner, step_status, step_conclusion):
        from types import SimpleNamespace
        from unittest import mock
        from factory_governance.canonical import digest
        from factory_pipeline import cloud
        record = {"kind": "review", "candidate_sha": "c" * 40,
                  "run": {"id": "200", "attempt": 1, "job": "review"}}
        producer = {"run_id": "200", "job": "review", "runner": "attempt-2-conclude", "core_sha": "a" * 40}
        key = digest(record)
        book = SimpleNamespace(evidence=lambda task_id: {key[7:]: {"record": record, "producer": producer}},
                               continuation_runs=lambda task_id: frozenset())
        ctx = SimpleNamespace(book=book, task_id="SBX-0005-1", run={"id": "200", "attempt": 1}, runner=runner)
        task = SimpleNamespace(accepted=[("REVIEWED", "review", "c" * 40, key)])
        job = {"name": "conclude / attempt-2-conclude", "steps": [
            {"name": "Advance durable stage", "started_at": "2026-12-05T21:35:00Z",
             "status": step_status, "conclusion": step_conclusion}]}

        def api(core, method, path, status, body=None):
            if path.endswith("/jobs?per_page=100"):
                return {"total_count": 1, "jobs": [job]}
            return {"id": 200, "event": "workflow_dispatch", "head_sha": "a" * 40}
        with mock.patch.object(cloud, "_object", side_effect=api), \
                mock.patch.object(cloud, "_trusted_controller_run", return_value=True):
            cloud._prove_evidence(None, ctx, task, None)

    def test_the_current_grouped_job_proves_its_own_earlier_evidence(self):
        self.prove("attempt-2-conclude", "in_progress", None)
        self.prove("attempt-2-conclude", "completed", "success")

    def test_an_unfinished_job_of_another_runner_is_still_refused(self):
        from factory_pipeline import PipelineError
        with self.assertRaisesRegex(PipelineError, "no started trusted runner"):
            self.prove("attempt-2-final", "in_progress", None)
        with self.assertRaisesRegex(PipelineError, "no started trusted runner"):
            self.prove("attempt-2-conclude", "queued", None)
