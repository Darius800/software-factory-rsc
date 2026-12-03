"""OPS-02: private projects call the public engine; state and evidence stay private."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from factory_pipeline import PipelineError
from factory_pipeline.deployment import execution_context
from factory_pipeline import registry
from factory_state import StateError
from factory_state.ledger import CORE_REPOSITORY, PROJECT_STATE_REF, core_state_book, project_state_book, state_book

SHA = "a" * 40
PROJECT = "example-owner/private-app"
ENGINE = "example-owner/software-factory-rsc"


def env(**overrides):
    base = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": PROJECT, "FACTORY_ENGINE_REPOSITORY": ENGINE,
            "FACTORY_ENGINE_SHA": SHA, "FACTORY_ENGINE_WORKFLOW": ".github/workflows/factory-stage.yml"}
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not None}


class API:
    def __init__(self, repository):
        self.repository = repository


class ExecutionContextTests(unittest.TestCase):
    def test_project_context_binds_the_pinned_engine_workflow(self):
        context = execution_context(env(), PROJECT)
        self.assertEqual((context.mode, context.repository, context.engine_repository, context.engine_sha),
                         ("project", PROJECT, ENGINE, SHA))

    def test_core_context_is_unchanged(self):
        context = execution_context({"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": CORE_REPOSITORY,
                                     "GITHUB_SHA": SHA})
        self.assertEqual((context.mode, context.repository), ("core", CORE_REPOSITORY))

    def test_untrusted_contexts_fail_closed(self):
        for name, values, project in (
                ("not actions", env(GITHUB_ACTIONS=None), PROJECT),
                ("unpinned engine ref", env(FACTORY_ENGINE_SHA="main"), PROJECT),
                ("short sha", env(FACTORY_ENGINE_SHA="a" * 7), PROJECT),
                ("other workflow", env(FACTORY_ENGINE_WORKFLOW=".github/workflows/ci.yml"), PROJECT),
                ("engine is the caller", env(FACTORY_ENGINE_REPOSITORY=PROJECT), PROJECT),
                ("missing engine", env(FACTORY_ENGINE_REPOSITORY=None), PROJECT),
                ("other registered project", env(), "example-owner/other"),
                ("bad repository", env(GITHUB_REPOSITORY="../x"), None),
                ("dot repository", env(GITHUB_REPOSITORY="owner/.."), None),
                ("dotted owner", env(FACTORY_ENGINE_REPOSITORY="a.b/engine"), PROJECT),
                ("core without sha", {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": CORE_REPOSITORY}, None)):
            with self.subTest(name), self.assertRaises(PipelineError):
                execution_context(values, project)


class ProjectStateTests(unittest.TestCase):
    def test_project_state_uses_the_projects_own_ref(self):
        book = project_state_book(API(PROJECT), PROJECT)
        self.assertEqual(book.store.ref, PROJECT_STATE_REF)
        self.assertIs(book.store.api.__class__, API)

    def test_project_state_refuses_foreign_or_core_credentials(self):
        for api, repository in ((API("example-owner/other"), PROJECT), (API(CORE_REPOSITORY), CORE_REPOSITORY),
                                (API(PROJECT), "not a repository")):
            with self.subTest(api=api.repository, repository=repository), self.assertRaises(StateError):
                project_state_book(api, repository)

    def test_state_book_selects_by_credential(self):
        self.assertEqual(state_book(API(PROJECT), PROJECT).store.ref, PROJECT_STATE_REF)
        core = state_book(API(CORE_REPOSITORY), PROJECT)
        self.assertEqual(core.store.ref, core_state_book(API(CORE_REPOSITORY), PROJECT).store.ref)
        self.assertNotEqual(core.store.ref, PROJECT_STATE_REF)


class ProjectRegistryTests(unittest.TestCase):
    def test_default_registry_is_the_core_directory(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FACTORY_REGISTRY_DIR", None)
            self.assertEqual(registry.registry_directory(), registry.REGISTRY_DIRECTORY)

    def test_project_registry_must_be_an_absolute_factory_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            good = Path(directory) / ".factory"
            good.mkdir()
            with mock.patch.dict(os.environ, {"FACTORY_REGISTRY_DIR": str(good)}):
                self.assertEqual(registry.registry_directory(), good)
            for bad in (str(Path(directory)), ".factory", str(Path(directory) / "missing" / ".factory")):
                with self.subTest(bad=bad), mock.patch.dict(os.environ, {"FACTORY_REGISTRY_DIR": bad}), \
                        self.assertRaises(PipelineError):
                    registry.registry_directory()

    def test_project_registry_keeps_the_accreditation_gate(self):
        import json
        import shutil
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / ".factory"
            shutil.copytree(registry.REGISTRY_DIRECTORY, target)
            data = json.loads((target / "registry.json").read_text(encoding="utf-8"))
            data["projects"]["sandbox"]["toolchain"] = "python-pytest"
            (target / "registry.json").write_text(json.dumps(data), encoding="utf-8")
            with mock.patch.dict(os.environ, {"FACTORY_REGISTRY_DIR": str(target)}), \
                    self.assertRaisesRegex(PipelineError, "not accredited"):
                registry.registered_task("sandbox", "email-normalization")


class WorkflowContractTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[1]

    def test_reusable_workflows_pin_and_verify_the_engine_with_least_privilege(self):
        for name in ("factory-route.yml", "factory-stage.yml"):
            text = (self.ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
            with self.subTest(name):
                self.assertIn("workflow_call:", text)
                self.assertIn("permissions: {}", text)
                self.assertIn("FACTORY_ENGINE_SHA: ${{ inputs.engine_sha }}", text)
                self.assertIn("FACTORY_ENGINE_REPOSITORY: ${{ inputs.engine_repository }}", text)
                self.assertIn(f"FACTORY_ENGINE_WORKFLOW: .github/workflows/{name}", text)
                self.assertIn('[[ "$ENGINE_SHA" =~ ^[0-9a-f]{40}$ ]]', text)
                self.assertIn('test "$(git rev-parse HEAD)" = "$ENGINE_SHA"', text)
                self.assertIn('v["payload"](Path.cwd()) == v["MANIFEST"].read_bytes()', text)
                self.assertNotIn("uses: actions/", text)
                self.assertNotIn("pull_request_target", text)
                self.assertNotRegex(text, r"(?m)^\s*secrets:\s*inherit")
                self.assertNotIn("administration", text)
                self.assertNotIn("pull-requests: write", text)
                # git refuses --detach together with a pathspec (Codex finding 4788776878).
                self.assertNotRegex(text, r"checkout[^\n]*--detach[^\n]*--\s")
                self.assertIn("git checkout -q FETCH_HEAD -- .factory", text)

    def test_caller_template_pins_the_engine_by_full_sha(self):
        text = (self.ROOT / "docs/templates/factory-project.yml").read_text(encoding="utf-8")
        self.assertIn("software-factory-rsc/.github/workflows/factory-stage.yml@REPLACE_WITH_REVIEWED_FULL_SHA", text)
        self.assertIn("engine_sha: REPLACE_WITH_REVIEWED_FULL_SHA", text)
        self.assertNotRegex(text, r"(?m)^\s*secrets:\s*inherit")


if __name__ == "__main__":
    unittest.main()
