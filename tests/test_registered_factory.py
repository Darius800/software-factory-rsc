import copy
import sys
import unittest
from pathlib import Path
from dataclasses import replace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from factory_governance.canonical import digest, load_strict
from factory_pipeline import PipelineError
from factory_pipeline.architect import planning_request
from factory_pipeline.cloud import _candidate_security_profile, _reviewer_mode, _trusted_controller_run
from factory_pipeline.intake import PUSH_REF, route, route_push
from factory_pipeline.registry import registered_task, prepare_registration, validate_binding, verify_oracle_binding
from factory_pipeline.reviewer import validate_review


class RegisteredFactoryTests(unittest.TestCase):
    def test_reserved_python_module_names_cannot_be_authorized(self):
        spec = copy.deepcopy(registered_task("sandbox", "email-normalization").spec)
        for module in ("json", "os", "sys", "importlib", "__main__", "json.decoder"):
            with self.subTest(module=module):
                spec["scope"]["write"] = [module.replace(".", "/") + ".py", "tests/test_target.py"]
                binding = {"path": "SBX-0006.json", "test_module": module, "test_function": "normalize"}
                with self.assertRaisesRegex(PipelineError, "invalid registered oracle target"):
                    validate_binding(spec, binding)
        spec["scope"]["write"] = ["textnorm.py", "tests/test_target.py"]
        validate_binding(spec, {"path": "SBX-0006.json", "test_module": "textnorm", "test_function": "normalize"})

    def test_java_acceptance_materializes_only_sources_in_reviewed_scope(self):
        from unittest.mock import patch
        from factory_pipeline.cloud import PilotExecutor

        target = "src/main/java/example/Target.java"
        helper = "src/main/java/helpers/Helper.java"
        tree = dict.fromkeys((target, helper, "src/main/java/other/Unused.java",
                              "src/test/java/example/TargetTest.java", "pom.xml"), b"")
        executor = PilotExecutor("java-junit", java_source_scope=(
            target, "src/main/java/helpers/**", "src/test/java/**", "pom.xml"))
        with patch("factory_pipeline.cloud.Sandbox") as sandbox, \
                patch("factory_pipeline.cloud._materialize") as materialize, \
                patch("factory_pipeline.cloud.run_polyglot_oracle") as oracle:
            executor.acceptance(tree, {"language": "java", "module": target}, "green")
            self.assertEqual(set(materialize.call_args.args[0]), {target, helper})
            self.assertEqual(set(oracle.call_args.kwargs["java_sources"]), {target, helper})
            sandbox.return_value.destroy.assert_called_once()

    def test_cloud_unittest_regression_rejects_all_skipped_suite(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from factory_pipeline.cloud import PilotExecutor

        class FakeSandbox:
            def load_workspace(self, root):
                pass
            def load_trusted(self, name, data):
                return Path(name)
            def run(self, command, timeout):
                # FIX-22: the verdict comes from the Core runner's frame only.
                return SimpleNamespace(returncode=0, stderr=b"Ran 1 test in 0.001s\n\nOK\n",
                    stdout=b'\n\x1eFACTORY-ORACLE/2 result {"tests": 1, "failures": 0, "errors": 0, '
                           b'"skipped": 1, "expected_failures": 0, "unexpected_successes": 0}\n')
            def destroy(self):
                pass

        with patch("factory_pipeline.cloud.Sandbox", FakeSandbox):
            result = PilotExecutor("python-unittest").regression({})
        self.assertEqual(result["status"], "ERROR")

    def test_cloud_review_sources_expands_authorized_globs_only(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from factory_pipeline.cloud import _review_sources

        candidate = {
            "factory_demo/helpers/bounds.py": b"def bound(value): return value\n",
            "factory_demo/src/main.py": b"from helpers import bounds\n",
            "outside.py": b"secret context\n",
        }
        ctx = SimpleNamespace(spec={"scope": {"read": ["factory_demo/helpers/**"],
                                               "write": ["factory_demo/src/**"]}})
        with patch("factory_pipeline.cloud.pipeline.candidate_tree", return_value=candidate):
            sources = _review_sources(ctx, object())
        self.assertEqual(set(sources), {"factory_demo/helpers/bounds.py", "factory_demo/src/main.py"})
        self.assertNotIn("outside.py", sources)

    def test_cloud_unittest_failure_plus_runtime_error_is_inconclusive(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from factory_pipeline.cloud import PilotExecutor

        class FakeSandbox:
            def load_workspace(self, root):
                pass
            def load_trusted(self, name, data):
                return Path(name)
            def run(self, command, timeout):
                return SimpleNamespace(returncode=1, stderr=b"",
                    stdout=b'\n\x1eFACTORY-ORACLE/2 result {"tests": 2, "failures": 1, "errors": 1, '
                           b'"skipped": 0, "expected_failures": 0, "unexpected_successes": 0}\n')
            def destroy(self):
                pass

        with patch("factory_pipeline.cloud.Sandbox", FakeSandbox):
            result = PilotExecutor("python-unittest").regression({})
        self.assertEqual(result["status"], "ERROR")

    def test_cloud_security_uses_spec_profile_instead_of_project_default(self):
        registration = registered_task("sandbox", "email-normalization")
        spec = copy.deepcopy(registration.spec)
        spec["profile"] = "critical"
        self.assertEqual(registration.project["profile"], "standard")
        self.assertEqual(_candidate_security_profile(spec), "critical")

    def test_registry_preserves_pilot_contract_and_refuses_unknown_targets(self):
        registration = registered_task("sandbox", "email-normalization")
        old = load_strict((ROOT / "docs/pilot/SBX-0001.authorization.template.json").read_bytes())
        self.assertEqual(digest(registration.project), old["project_digest"])
        self.assertEqual(digest(registration.spec), old["spec_digest"])
        for project, key in (("other", "email-normalization"), ("sandbox", "../SBX-0001")):
            with self.subTest(project=project, key=key), self.assertRaises(PipelineError):
                registered_task(project, key)

        spec = copy.deepcopy(registration.spec)
        spec["scope"]["write"].append("outside/unauthorized.py")
        with self.assertRaisesRegex(PipelineError, "outside registered project scope"):
            registration.validate_scope(spec)

    def test_pytest_binding_does_not_enable_unreviewed_project_dependencies(self):
        from unittest.mock import patch
        from factory_pipeline import registry as module
        from factory_pipeline.cloud import PilotExecutor
        real = module._document
        def documents(name):
            data = real(name)
            if name == "registry.json":
                data["projects"]["sandbox"]["toolchain"] = "python-pytest"
            return data
        # FIX-22: pytest is not an accredited toolchain; it is refused first.
        with patch.object(module, "_document", side_effect=documents), \
                self.assertRaisesRegex(PipelineError, "not accredited"):
            registered_task("sandbox", "email-normalization")
        # The dependency rule below is still checked, as if it were accredited.
        accredited = patch.object(module, "ACCREDITED_TOOLCHAINS", frozenset({"python-unittest", "python-pytest"}))
        accredited.start()
        self.addCleanup(accredited.stop)
        with patch.object(module, "_document", side_effect=documents):
            registration = registered_task("sandbox", "email-normalization")
            self.assertEqual(registration.toolchain, "python-pytest")
            self.assertEqual(PilotExecutor(registration.toolchain).toolchain, "python-pytest")
        def unreviewed(name):
            data = documents(name)
            if name == "SBX-0001.json":
                data["dependencies"] = ["unreviewed-package"]
            return data
        with patch.object(module, "_document", side_effect=unreviewed), self.assertRaises(PipelineError):
            registered_task("sandbox", "email-normalization")
        with self.assertRaises(PipelineError):
            PilotExecutor("unknown")

    def test_node_binding_is_language_specific_and_refuses_runtime_changes(self):
        from factory_pipeline.registry import TOOLCHAINS
        from factory_pipeline.cloud import PilotExecutor
        registration = registered_task("sandbox", "email-normalization")
        spec = copy.deepcopy(registration.spec)
        for toolchain, module, test_path in (("javascript-jest", "src/value.cjs", "tests/value.test.cjs"),
                                             ("javascript-vitest", "src/value.mjs", "tests/value.test.mjs"),
                                             ("typescript-vitest", "src/value.mts", "tests/value.test.mts")):
            language = TOOLCHAINS[toolchain][0]
            spec["scope"]["write"] = [module, test_path]
            binding = {"path": "SBX-0006.json", "test_module": module, "test_function": "normalize"}
            validate_binding(spec, binding, language)
            self.assertEqual(PilotExecutor(toolchain).language, language)
            oracle = {"language": language, "module": module, "cases": [{"function": "normalize"}]}
            verify_oracle_binding(oracle, binding, language)
            with self.assertRaises(PipelineError):
                verify_oracle_binding({**oracle, "language": "python"}, binding, language)
            for bad in ("package.json", "node_modules/other.js", ".factory-reports/test.js", "src/*.js"):
                mutated = copy.deepcopy(spec)
                mutated["scope"]["write"].append(bad)
                with self.assertRaises(PipelineError):
                    validate_binding(mutated, binding, language)

    def test_java_binding_is_explicit_and_refuses_build_script_scope(self):
        from factory_pipeline.cloud import PilotExecutor
        spec = copy.deepcopy(registered_task("sandbox", "email-normalization").spec)
        spec["scope"]["write"] = ["src/main/java/factory/Value.java", "src/test/java/factory/ValueTest.java"]
        binding = {"path": "SBX-0006.json", "test_module": "src/main/java/factory/Value.java",
                   "test_function": "normalize"}
        validate_binding(spec, binding, "java")
        self.assertEqual(PilotExecutor("java-junit").language, "java")
        for bad in ("pom.xml", "build.gradle", "src/main/java/factory/OtherTest.java", "other/Value.java"):
            changed = copy.deepcopy(spec)
            changed["scope"]["write"].append(bad)
            with self.assertRaises(PipelineError):
                validate_binding(changed, binding, "java")

    def test_java_closure_requires_exact_human_authorized_bytes(self):
        from unittest.mock import patch
        from factory_pipeline.registry import reviewed_java_pins
        from factory_pipeline.cloud import PilotExecutor
        spec = copy.deepcopy(registered_task("sandbox", "email-normalization").spec)
        row = {"group": "org.example", "artifact": "library", "version": "1.0",
               "sha256": "a" * 64, "size": 10}
        binding = {"java_dependencies": [row]}
        spec["dependencies"] = ["maven:org.example:library:1.0:sha256:" + "a" * 64 + ":10"]
        pins = reviewed_java_pins(spec, binding, "java-junit")
        with patch("factory_pipeline.cloud.prepare_java_dependencies", return_value={}) as acquire:
            executor = PilotExecutor("java-junit", java_pins=pins)
            acquire.assert_not_called()
            executor.java_artifacts()
            executor.java_artifacts()
            acquire.assert_called_once_with(pins)
        for bad in ({**row, "sha256": "b" * 64}, {**row, "size": 11}, {**row, "version": "2.0"}):
            with self.assertRaises(PipelineError):
                reviewed_java_pins(spec, {"java_dependencies": [bad]}, "java-junit")
        for toolchain in ("python-unittest", "javascript-jest", "php-phpunit"):
            with self.assertRaises(PipelineError):
                reviewed_java_pins(spec, binding, toolchain)
        with self.assertRaises(PipelineError):
            reviewed_java_pins(spec, {}, "java-junit")

    def test_native_java_registration_binds_full_inventory_and_dispatch(self):
        from unittest.mock import patch
        from factory_pipeline.registry import reviewed_java_pins, reviewed_java_native
        from factory_pipeline.cloud import PilotExecutor
        spec = copy.deepcopy(registered_task("sandbox", "email-normalization").spec)
        spec["scope"]["write"] = ["src/main/java/factory/Value.java", "src/test/java/factory/ValueTest.java"]
        row = {"group": "org.example", "artifact": "library", "version": "1.0",
               "sha256": "a" * 64, "size": 10}
        for manager in ("maven", "gradle"):
            with self.subTest(manager=manager):
                native = {"manager": manager, "repository": [
                    {**row, "kind": "jar"}, {**row, "kind": "pom", "sha256": "b" * 64}]}
                binding = {"path": "SBX-0006.json", "test_module": spec["scope"]["write"][0],
                           "test_function": "normalize", "java_dependencies": [row], "java_native": native}
                spec["dependencies"] = ["maven:org.example:library:1.0:sha256:" + "a" * 64 + ":10",
                                        "java-native:" + digest(native)]
                validate_binding(spec, binding, "java")
                oracle = reviewed_java_pins(spec, binding, "java-junit")
                contract = reviewed_java_native(binding, oracle)
                executor = PilotExecutor("java-junit", java_pins=oracle, java_native=contract)
                runner = "run_native_maven" if manager == "maven" else "run_native_gradle"
                with patch("factory_pipeline.cloud.prepare_repository", return_value={"fixture": b"data"}) as acquire, \
                        patch("shutil.which", return_value="/usr/bin/tool"), \
                        patch("factory_pipeline.cloud.Sandbox") as box, \
                        patch("factory_pipeline.cloud." + runner, return_value={"status": "PASS"}) as native_run:
                    self.assertEqual(executor.regression({"src/main/java/factory/Value.java": b"test"}),
                                     {"status": "PASS"})
                    acquire.assert_called_once_with(contract[1])
                    self.assertEqual(native_run.call_args.args[3], contract[1])
                    box.return_value.destroy.assert_called_once()
                mutated = copy.deepcopy(binding)
                mutated["java_native"]["repository"][1]["sha256"] = "c" * 64
                with self.assertRaises(PipelineError):
                    reviewed_java_pins(spec, mutated, "java-junit")
                mutated["java_native"]["repository"] = [native["repository"][1]]
                with self.assertRaises(PipelineError):
                    reviewed_java_native(mutated, oracle)
                with self.assertRaises(PipelineError):
                    reviewed_java_pins(spec, binding, "php-phpunit")
                with self.assertRaises(PipelineError):
                    PilotExecutor("python-unittest", java_native=contract)

    def test_native_package_registry_requires_exact_active_contract(self):
        from factory_pipeline.registry import reviewed_java_pins
        from factory_pipeline.package_contract import active_packages
        from factory_pipeline.cloud import PilotExecutor
        spec = copy.deepcopy(registered_task("sandbox", "email-normalization").spec)
        spec["scope"]["write"] = ["src/value.cjs", "tests/value.test.cjs"]
        graph = {"roots": {"demo": "demo@1.0.0"}, "edges": {"demo@1.0.0": {}}}
        contract = {"manager": "pnpm", "packages": [{"name": "demo", "version": "1.0.0",
                    "sha512": "a" * 128}], "sources": [], "graph": graph}
        spec["dependencies"] = ["native-packages:" + digest(contract)]
        binding = {"path": "SBX-0006.json", "test_module": "src/value.cjs",
                   "test_function": "normalize", "native_packages": contract}
        validate_binding(spec, binding, "javascript")
        self.assertEqual(reviewed_java_pins(spec, binding, "javascript-jest"), ())
        native = active_packages(spec, binding, "javascript")
        self.assertEqual(PilotExecutor("javascript-jest", native_packages=native).native_packages, native)
        with self.assertRaises(PipelineError):
            PilotExecutor("php-phpunit", native_packages=native)
        with self.assertRaises(PipelineError):
            reviewed_java_pins(spec, binding, "python-unittest")
        for bad in ("package.json", "src/vendor/a.cjs", "other/value.cjs"):
            changed = copy.deepcopy(spec)
            changed["scope"]["write"].append(bad)
            with self.assertRaises(PipelineError):
                validate_binding(changed, binding, "javascript")
        changed = copy.deepcopy(contract)
        changed.pop("graph")
        with self.assertRaises(PipelineError):
            active_packages({"dependencies": ["native-packages:" + digest(changed)]},
                            {"native_packages": changed}, "javascript")
        changed = copy.deepcopy(contract)
        changed["packages"][0]["sha512"] = "b" * 128
        with self.assertRaises(PipelineError):
            active_packages(spec, {"native_packages": changed}, "javascript")

    def test_native_package_workspace_failure_never_runs_oracle(self):
        from unittest.mock import patch
        from factory_exec.native_packages import ArchivePin
        from factory_pipeline.package_contract import ReviewedPackages
        from factory_pipeline.cloud import PilotExecutor
        pin = ArchivePin("demo", "1.0.0", "a" * 128)
        contract = ReviewedPackages("pnpm", (pin,), (),
            {"roots": {"demo": "demo@1.0.0"}, "edges": {"demo@1.0.0": {}}})
        executor = PilotExecutor("javascript-jest", native_packages=contract)
        with patch("factory_pipeline.cloud.Sandbox") as sandbox, \
                patch("factory_pipeline.cloud.prepare_pnpm", return_value=b"launcher"), \
                patch("factory_pipeline.cloud.prepare_npm_archives", return_value={}) as acquire, \
                patch("shutil.which", return_value="/usr/bin/node"), \
                patch("factory_pipeline.cloud.install_native_packages",
                      return_value={"status": "ERROR", "failure_stage": "identity"}), \
                patch("factory_pipeline.cloud.run_polyglot_oracle") as oracle:
            acquire.assert_not_called()
            with self.assertRaises(PipelineError):
                executor.acceptance({}, {"language": "javascript"}, "green")
            oracle.assert_not_called()
            sandbox.return_value.destroy.assert_called_once()

    def test_php_binding_is_explicit_and_refuses_vendor_or_other_test_layout(self):
        from factory_pipeline.cloud import PilotExecutor
        spec = copy.deepcopy(registered_task("sandbox", "email-normalization").spec)
        spec["scope"]["write"] = ["src/value.php", "tests/ValueTest.php"]
        binding = {"path": "SBX-0006.json", "test_module": "src/value.php", "test_function": "normalize"}
        validate_binding(spec, binding, "php")
        self.assertEqual(PilotExecutor("php-phpunit").language, "php")
        for bad in ("vendor/other.php", "src/test/ValueTest.php", "tests/other.php", "composer.json"):
            changed = copy.deepcopy(spec)
            changed["scope"]["write"].append(bad)
            with self.assertRaises(PipelineError):
                validate_binding(changed, binding, "php")

    def test_prepare_registration_is_append_only_and_grants_no_authority(self):
        registered = registered_task("sandbox", "email-normalization")
        spec = copy.deepcopy(registered.spec)
        spec["spec_id"] = "SBX-0006"
        spec["source_issue"]["number"] = 6
        proposal = {"spec": spec, "spec_digest": digest(spec),
                    "definition_of_ready": ["Review the exact scope."],
                    "definition_of_done": ["All acceptance cases pass."]}
        kwargs = dict(expected_issue=6, expected_base=spec["base_sha"],
                      test_module="factory_pilot.email", test_function="normalize_email")
        original_specs = load_strict(
            (ROOT / "factory_pipeline/projects/registry.json").read_bytes()
        )["projects"]["sandbox"]["specifications"]
        plan = prepare_registration("sandbox", "email-normalization", "new-task", proposal, **kwargs)
        self.assertEqual(plan["specification_path"], "SBX-0006.json")
        self.assertEqual(plan["spec_digest"], digest(spec))
        self.assertNotIn("authorization", plan)
        planned_specs = plan["registry"]["projects"]["sandbox"]["specifications"]
        self.assertEqual({key: value for key, value in planned_specs.items() if key != "new-task"},
                         original_specs)
        self.assertIn("new-task", planned_specs)
        with self.assertRaises(PipelineError):
            registered_task("sandbox", "new-task")
        for modified in ({**kwargs, "expected_issue": 7}, {**kwargs, "expected_base": "1" * 40},
                         {**kwargs, "test_module": "os"}, {**kwargs, "test_function": "_private"},
                         {**kwargs, "boundary_inputs": {"AC-999": "x"}}):
            with self.subTest(modified=modified), self.assertRaises(PipelineError):
                prepare_registration("sandbox", "email-normalization", "new-task", proposal, **modified)
        for selector in ("email-normalization", "../bad"):
            with self.assertRaises(PipelineError):
                prepare_registration("sandbox", "email-normalization", selector, proposal, **kwargs)
        for bad in ({"questions": ["What is the target?"]}, {**proposal, "spec_digest": "sha256:" + "0" * 64},
                    {**proposal, "authority": "owner"}):
            with self.assertRaises(PipelineError):
                prepare_registration("sandbox", "email-normalization", "new-task", bad, **kwargs)
        duplicate = copy.deepcopy(spec)
        duplicate["spec_id"] = registered.spec["spec_id"]
        with self.assertRaises(PipelineError):
            prepare_registration("sandbox", "email-normalization", "new-task",
                                 {**proposal, "spec": duplicate, "spec_digest": digest(duplicate)}, **kwargs)

    def test_registered_oracle_rejects_other_targets_and_missing_boundary(self):
        registration = registered_task("sandbox", "email-normalization")
        binding = registration.tester
        validate_binding(registration.spec, binding)
        oracle = {"language": "python", "module": binding["test_module"], "cases": [
            {"function": binding["test_function"], "criterion": "AC-3",
             "args": [binding["boundary_inputs"]["AC-3"]]}]}
        verify_oracle_binding(oracle, binding)
        for bad in ({**oracle, "module": "other"},
                    {**oracle, "cases": [{**oracle["cases"][0], "function": "other"}]},
                    {**oracle, "cases": [{**oracle["cases"][0], "args": ["short"]}]}):
            with self.assertRaises(PipelineError):
                verify_oracle_binding(bad, binding)

    def test_planning_event_requires_an_explicit_owner_label(self):
        owner = {"login": "owner", "type": "User"}
        issue = {"number": 2, "body": "factory plan sandbox email-normalization 6"}
        event = {"action": "labeled", "issue": issue, "sender": owner, "label": {"name": "factory:plan"}}
        self.assertEqual(planning_request(event, "owner"), ("sandbox", "email-normalization", "6"))
        for change in ({"action": "opened"}, {"sender": {**owner, "type": "Bot"}},
                       {"label": {"name": "factory:run"}}, {"issue": {**issue, "body": issue["body"] * 2}}):
            with self.subTest(change=change), self.assertRaises(PipelineError):
                planning_request({**event, **change}, "owner")

    def test_event_routes_registered_requests_without_granting_authority(self):
        owner = "example-owner"
        issue = {"number": 11, "body": "factory run sandbox email-normalization 123456"}
        event = {"action": "labeled", "issue": issue, "sender": {"login": owner, "type": "User"},
                 "label": {"name": "factory:run"}}
        self.assertEqual(route(event, owner, "refs/heads/main"),
                         ("run", "sandbox", "email-normalization", "123456"))
        with self.assertRaises(PipelineError):
            route(event, owner, "refs/heads/untrusted")
        with self.assertRaises(PipelineError):
            route({**event, "issue": {**issue, "body": "factory run production email-normalization 123456"}},
                  owner, "refs/heads/main")
        with self.assertRaises(PipelineError):
            route({**event, "issue": {**issue, "pull_request": {}}}, owner, "refs/heads/main")

    def test_empty_commit_dispatch_never_grants_task_authority(self):
        owner = "example-owner"
        head, parent = "1" * 40, "2" * 40
        commit = {"id": head, "message": "factory run sandbox email-normalization 123456"}
        event = {"ref": PUSH_REF, "repository": {"full_name": "example-owner/software-factory"},
                 "after": head, "before": parent, "head_commit": commit, "commits": [commit],
                 "created": False, "deleted": False, "forced": False,
                 "sender": {"login": owner, "type": "User"}}
        self.assertEqual(route_push(event, owner, PUSH_REF, head, parent, True),
                         ("run", "sandbox", "email-normalization", "123456"))
        for changes in ({"forced": True}, {"created": True}, {"commits": [commit, commit]},
                        {"before": "3" * 40}, {"sender": {"login": owner, "type": "Bot"}},
                        {"repository": {"full_name": "other/software-factory"}},
                        {"head_commit": {**commit, "message": commit["message"] + "\nextra"}}):
            with self.subTest(changes=changes), self.assertRaises(PipelineError):
                route_push({**event, **changes}, owner, PUSH_REF, head, parent, True)
        with self.assertRaises(PipelineError):
            route_push(event, owner, PUSH_REF, head, parent, False)
        with self.assertRaises(PipelineError):
            route_push(event, owner, "refs/heads/main", head, parent, True)
        registration = registered_task("sandbox", "email-normalization")
        source = {"path": ".github/workflows/factory-controller.yml",
                  "repository": event["repository"], "head_branch": PUSH_REF.removeprefix("refs/heads/"),
                  "event": "push", "actor": event["sender"], "triggering_actor": event["sender"],
                  "head_sha": head, "head_commit": commit}
        self.assertTrue(_trusted_controller_run(source, registration, "123456"))
        self.assertFalse(_trusted_controller_run(source, registration))
        self.assertFalse(_trusted_controller_run(source, registration, "123457"))
        self.assertFalse(_trusted_controller_run({**source, "head_sha": parent}, registration, "123456"))

    def test_provenance_accepts_only_registered_owner_controller_runs(self):
        registration = registered_task("sandbox", "email-normalization")
        owner = {"login": "example-owner", "type": "User"}
        source = {"path": ".github/workflows/factory-controller.yml",
                  "repository": {"full_name": "example-owner/software-factory"},
                  "head_branch": "main", "event": "issues",
                  "actor": owner, "triggering_actor": owner}
        self.assertTrue(_trusted_controller_run(source, registration))
        self.assertTrue(_trusted_controller_run({**source, "head_branch": "feat/factory-final-01",
                                                 "event": "workflow_dispatch"}, registration))
        for change in ({"head_branch": "untrusted"}, {"event": "pull_request"},
                       {"path": ".github/workflows/other.yml"},
                       {"repository": {"full_name": "other/software-factory"}},
                       {"actor": {"login": "example-owner", "type": "Bot"}},
                       {"triggering_actor": {"login": "other", "type": "User"}}):
            with self.subTest(change=change):
                self.assertFalse(_trusted_controller_run({**source, **change}, registration))

    def test_reviewer_switch_requires_explicit_accreditation(self):
        registration = registered_task("sandbox", "email-normalization")
        self.assertEqual(_reviewer_mode(None, registration), ("codex", "codex"))
        alternate = copy.deepcopy(registration.project)
        reviewer = next(role for role in alternate["agents"] if role["role"] == "reviewer")
        reviewer.update(provider="opencode", model="qwen3.8-max", model_family="qwen")
        with self.assertRaisesRegex(PipelineError, "no approved independent accreditation"):
            _reviewer_mode(None, replace(registration, project=alternate))

        sha = "1" * 40
        proof = {"model": "qwen3.8-max", "head_sha": sha, "run": 8, "job": 9}

        class API:
            def request(self, method, path, body=None):
                if "runs" in path:
                    return 200, {"head_sha": sha, "path": ".github/workflows/factory-reviewer-accreditation.yml",
                                 "repository": {"full_name": "example-owner/software-factory"}}
                return 200, {"head_sha": sha, "run_id": 8, "name": "reviewer (qwen3.8-max)", "conclusion": "success",
                             "steps": [{"name": "Accredit candidate-bound Reviewer", "conclusion": "success"}]}

        self.assertEqual(_reviewer_mode(API(), replace(registration, project=alternate, reviewer_accreditation=proof)),
                         ("opencode", "qwen3.8-max"))

    def test_reviewer_refuses_mutation_stale_sha_and_fabricated_citations(self):
        sha = "1" * 40
        sources = {"task.py": "def value():\n    return 2\n"}
        finding = {"kind": "functional", "path": "task.py", "line": 2, "quote": "    return 2"}
        answer = {"candidate_sha": sha, "verdict": "FINDINGS", "findings": [finding]}
        self.assertEqual(validate_review(answer, sha, sources)["status"], "FINDINGS")
        for bad in (
            {**answer, "candidate_sha": "2" * 40},
            {**answer, "patch": "unauthorized"},
            {**answer, "findings": [{**finding, "line": True}]},
            {**answer, "findings": [{**finding, "quote": "invented"}]},
            {**answer, "verdict": "CLEAN"},
        ):
            with self.subTest(bad=bad), self.assertRaises(PipelineError):
                validate_review(bad, sha, sources)
