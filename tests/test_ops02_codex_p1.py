"""OPS-02 regressions for the three P1 review findings on PR #1.

4788776857: engine accreditation reads must not use the project state client.
4788776872: evidence provenance must accept the private caller workflow that
            used the pinned engine stage workflow, and nothing else.
4788776878: the registration checkout must not combine --detach with a path
            (asserted in test_ops02_project_context.WorkflowContractTests and
            reproduced here with real git).
"""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import factory_pipeline.cloud as cloud
from factory_governance.canonical import load_strict
from factory_pipeline.deployment import ExecutionContext
from factory_pipeline.registry import registered_task

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "example-owner/factory-sandbox"
ENGINE = "example-owner/software-factory-rsc"
ENGINE_SHA = "b" * 40
CONTEXT = ExecutionContext("project", PROJECT, ENGINE, ENGINE_SHA)


class RecordingAPI:
    def __init__(self, repository, responses):
        self.repository, self.responses, self.calls = repository, responses, []

    def request(self, method, path, body=None):
        self.calls.append((method, path))
        return (200, self.responses[path]) if path in self.responses else (404, {})


class ProjectDeployment:
    """Set the controller deployment for one test, as main() does."""

    def __init__(self, engine):
        self.engine = engine

    def __enter__(self):
        self.token = cloud._DEPLOYMENT.set((CONTEXT, self.engine))
        return self

    def __exit__(self, *exc):
        cloud._DEPLOYMENT.reset(self.token)


def accreditation_runs(repository, branch, event="workflow_dispatch", actor="example-owner"):
    receipt = load_strict((ROOT / "docs/pilot/auditor-accreditation.json").read_bytes())
    run = {"head_sha": receipt["head_sha"], "event": event, "run_attempt": 1, "head_branch": branch,
           "path": ".github/workflows/factory-provider-accreditation.yml",
           "repository": {"full_name": repository},
           "actor": {"login": actor}, "triggering_actor": {"login": actor}}
    job = {"run_id": receipt["run"], "head_sha": receipt["head_sha"], "name": f"opencode-go ({receipt['model']})",
           "conclusion": "success",
           "steps": [{"name": "Accredit Auditor on the four prepared cases", "conclusion": "success"}]}
    return {f"actions/runs/{receipt['run']}": run, f"actions/jobs/{receipt['job']}": job}


class AccreditationClientTests(unittest.TestCase):
    """Finding 4788776857."""

    def test_project_context_reads_accreditation_from_the_engine(self):
        project = registered_task("sandbox", "email-normalization").project
        state = RecordingAPI(PROJECT, {})
        engine = RecordingAPI(ENGINE, accreditation_runs(ENGINE, "main"))
        with ProjectDeployment(engine):
            self.assertTrue(cloud._accredited(state, project))
        self.assertEqual(state.calls, [])
        self.assertEqual(len(engine.calls), 2)

    def test_project_context_refuses_runs_of_another_repository_or_branch(self):
        project = registered_task("sandbox", "email-normalization").project
        for repository, branch in ((PROJECT, "main"), (cloud.CORE_REPOSITORY, "feat/factory-final-01"),
                                   (ENGINE, "feat/other")):
            with self.subTest(repository=repository, branch=branch):
                engine = RecordingAPI(ENGINE, accreditation_runs(repository, branch))
                with ProjectDeployment(engine):
                    self.assertFalse(cloud._accredited(RecordingAPI(PROJECT, {}), project))

    def test_project_context_requires_an_owner_dispatch(self):
        project = registered_task("sandbox", "email-normalization").project
        for event, actor in (("push", "example-owner"), ("workflow_dispatch", "someone-else"),
                             ("pull_request", "example-owner")):
            with self.subTest(event=event, actor=actor):
                engine = RecordingAPI(ENGINE, accreditation_runs(ENGINE, "main", event, actor))
                with ProjectDeployment(engine):
                    self.assertFalse(cloud._accredited(RecordingAPI(PROJECT, {}), project))

    def test_core_context_is_unchanged(self):
        project = registered_task("sandbox", "email-normalization").project
        core = RecordingAPI(cloud.CORE_REPOSITORY,
                            accreditation_runs(cloud.CORE_REPOSITORY, "feat/factory-final-01", "push"))
        self.assertTrue(cloud._accredited(core, project))
        self.assertEqual(len(core.calls), 2)
        dispatched = RecordingAPI(cloud.CORE_REPOSITORY,
                                  accreditation_runs(cloud.CORE_REPOSITORY, "feat/factory-final-01"))
        self.assertFalse(cloud._accredited(dispatched, project))


def project_run(**overrides):
    run = {"path": ".github/workflows/factory.yml", "repository": {"full_name": PROJECT},
           "head_branch": "main", "event": "workflow_dispatch",
           "actor": {"login": "example-owner", "type": "User"},
           "triggering_actor": {"login": "example-owner", "type": "User"},
           "referenced_workflows": [{"path": f"{ENGINE}/.github/workflows/factory-stage.yml@{ENGINE_SHA}",
                                     "sha": ENGINE_SHA, "ref": ENGINE_SHA}]}
    run.update(overrides)
    return run


class ProjectProvenanceTests(unittest.TestCase):
    """Finding 4788776872."""

    def setUp(self):
        self.registered = registered_task("sandbox", "email-normalization")

    def test_private_caller_run_with_the_pinned_engine_stage_is_trusted(self):
        with ProjectDeployment(RecordingAPI(ENGINE, {})):
            self.assertTrue(cloud._trusted_controller_run(project_run(), self.registered, "501"))
            self.assertTrue(cloud._trusted_controller_run(project_run(event="issues"), self.registered, "501"))

    def test_other_provenance_is_refused(self):
        other_stage = [{"path": f"{ENGINE}/.github/workflows/factory-route.yml@{ENGINE_SHA}", "sha": ENGINE_SHA}]
        cases = {
            "core controller path": project_run(path=".github/workflows/factory-controller.yml"),
            "other repository": project_run(repository={"full_name": "example-owner/other"}),
            "unregistered branch": project_run(head_branch="feature/x"),
            "non-owner actor": project_run(actor={"login": "someone", "type": "User"}),
            "bot trigger": project_run(triggering_actor={"login": "example-owner", "type": "Bot"}),
            "push event": project_run(event="push"),
            "other engine sha": project_run(referenced_workflows=[
                {"path": f"{ENGINE}/.github/workflows/factory-stage.yml@{'c' * 40}", "sha": "c" * 40}]),
            "other engine repository": project_run(referenced_workflows=[
                {"path": f"example-owner/fork/.github/workflows/factory-stage.yml@{ENGINE_SHA}", "sha": ENGINE_SHA}]),
            "route workflow only": project_run(referenced_workflows=other_stage),
            "no engine workflow": project_run(referenced_workflows=[]),
        }
        with ProjectDeployment(RecordingAPI(ENGINE, {})):
            for name, run in cases.items():
                with self.subTest(name):
                    self.assertFalse(cloud._trusted_controller_run(run, self.registered, "501"))

    def test_core_context_still_requires_the_core_controller(self):
        self.assertFalse(cloud._trusted_controller_run(project_run(), self.registered, "501"))


class RegistrationCheckoutTests(unittest.TestCase):
    """Finding 4788776878, with real git."""

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_path_checkout_without_detach_fetches_the_registration(self):
        with tempfile.TemporaryDirectory() as directory:
            source, target = Path(directory) / "source", Path(directory) / "target"
            for path in (source, target):
                subprocess.run(["git", "init", "-q", str(path)], check=True)
            (source / ".factory").mkdir()
            (source / ".factory" / "registry.json").write_text("{}\n", encoding="utf-8")
            git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
            subprocess.run([*git, "-C", str(source), "add", "-A"], check=True)
            subprocess.run([*git, "-C", str(source), "commit", "-q", "-m", "x"], check=True)
            sha = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True,
                                 capture_output=True, text=True).stdout.strip()
            subprocess.run(["git", "-C", str(target), "fetch", "-q", str(source), sha], check=True)
            refused = subprocess.run(["git", "-C", str(target), "checkout", "-q", "--detach", "FETCH_HEAD",
                                      "--", ".factory"], capture_output=True, text=True)
            self.assertNotEqual(refused.returncode, 0)
            subprocess.run(["git", "-C", str(target), "checkout", "-q", "FETCH_HEAD", "--", ".factory"], check=True)
            self.assertTrue((target / ".factory" / "registry.json").is_file())
            for name in ("factory-route.yml", "factory-stage.yml"):
                text = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
                self.assertIn("git checkout -q FETCH_HEAD -- .factory", text)


if __name__ == "__main__":
    unittest.main()
