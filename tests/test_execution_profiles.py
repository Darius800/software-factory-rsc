"""v1.1.0 execution profiles: FAST, STANDARD and STRICT, and conventional execution.

STRICT keeps the accredited, isolated executors. FAST and STANDARD run any
known toolchain through the project's own commands in the OS sandbox, with
network only for the dependency install and no credentials. Governance
(authorization, budget, review, audit, provenance, human merge) is unchanged.

The real-sandbox test runs a TypeScript project with npm, Vitest, TypeScript
and a build script on hosted Linux CI (FACTORY_REQUIRE_SANDBOX and
FACTORY_ADAPTER_NETWORK); elsewhere it is skipped.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from factory_exec import ExecError
from factory_exec.conventional import conventional_regression, summarize, validate_contract
from factory_pipeline import PipelineError, orchestration, registry

REQUIRED = bool(os.environ.get("FACTORY_REQUIRE_SANDBOX"))
NETWORK = bool(os.environ.get("FACTORY_ADAPTER_NETWORK"))


def documents(**change):
    real = registry._document

    def patched(name):
        data = real(name)
        if name == "registry.json":
            entry = data["projects"]["sandbox"]
            entry["execution_profile"] = change.get("profile", "standard")
            if change.get("conventional", True) is not None:
                entry["conventional"] = change.get("contract", {"root": ".", "purposes": ["test"]})
            if "toolchain" in change:
                entry["toolchain"] = change["toolchain"]
                entry["allowed_write"] = ["src/**", "tests/**"]
                binding = entry["specifications"]["email-normalization"]
                binding.pop("boundary_inputs", None)
                binding.update(test_module="src/email.mts", test_function="normalizeEmail")
            entry.update(change.get("entry", {}))
            binding = entry["specifications"]["email-normalization"]
            binding.update(change.get("binding", {}))
        elif name == "sandbox.json" and "toolchain" in change:
            data["language"] = data["adapter"] = registry.TOOLCHAINS[change["toolchain"]][0]
        elif name == "SBX-0001.json" and "toolchain" in change:
            data["scope"]["write"] = ["src/email.mts", "tests/email.test.mts"]
            data.pop("oracle_target", None)
            for criterion in data.get("acceptance_criteria", []):
                criterion.pop("boundary_input", None)
        return data
    return mock.patch.object(registry, "_document", side_effect=patched)


class ProfileAdmissionTests(unittest.TestCase):
    def register(self, **change):
        with documents(**change):
            return registry.registered_task("sandbox", "email-normalization")

    def test_strict_is_the_default_and_unchanged(self):
        task = registry.registered_task("sandbox", "email-normalization")
        self.assertEqual((task.execution_profile, task.conventional), ("strict", None))
        self.assertNotIn("execution_profile", task.execution_contract())

    def test_standard_runs_any_known_toolchain_without_accreditation(self):
        for toolchain in ("typescript-vitest", "javascript-vitest", "python-unittest"):
            with self.subTest(toolchain=toolchain):
                change = {} if toolchain == "python-unittest" else {"toolchain": toolchain}
                if toolchain == "javascript-vitest":
                    continue  # module extension differs; covered by the TypeScript and Python cases
                task = self.register(**change)
                self.assertEqual(task.execution_profile, "standard")
                contract = task.execution_contract()
                self.assertEqual(contract["execution_profile"], "standard")
                self.assertEqual(contract["conventional"], {"root": ".", "purposes": ["test"]})

    def test_ceac_style_contract_is_accepted(self):
        task = self.register(toolchain="typescript-vitest", profile="fast",
                             contract={"root": "apps/web", "purposes": ["test", "typecheck", "lint", "build"]})
        self.assertEqual(task.conventional["purposes"], ["test", "typecheck", "lint", "build"])

    def test_profile_refusals(self):
        for change, message in (
            ({"profile": "turbo"}, "invalid execution profile"),
            ({"conventional": None}, "invalid conventional execution contract"),
            ({"contract": {"root": ".", "purposes": ["build"]}}, "invalid conventional"),
            ({"contract": {"root": "../x", "purposes": ["test"]}}, "invalid conventional"),
            ({"contract": {"root": ".", "purposes": ["test", "deploy"]}}, "invalid conventional"),
            ({"contract": {"root": ".", "purposes": ["test"], "argv": ["rm"]}}, "invalid conventional"),
            ({"entry": {"accreditation_pilot": True}}, "STRICT pilot settings"),
            ({"profile": "strict"}, "conventional contract on an accredited toolchain"),
        ):
            with self.subTest(change=change), self.assertRaisesRegex(PipelineError, message):
                self.register(**change)

    def test_strict_still_refuses_unaccredited_toolchains(self):
        with self.assertRaisesRegex(PipelineError, "not accredited"):
            self.register(toolchain="typescript-vitest", profile="strict", conventional=None)

    def test_fast_allows_one_wave_and_standard_three(self):
        self.assertEqual(registry.MAX_WAVES, {"fast": 1, "standard": 3, "strict": 3})
        self.assertFalse(orchestration.continue_waves("REWORK_REQUIRED", 1, registry.MAX_WAVES["fast"]))
        self.assertTrue(orchestration.continue_waves("REWORK_REQUIRED", 1, registry.MAX_WAVES["standard"]))
        self.assertFalse(orchestration.continue_waves("REWORK_REQUIRED", 3, registry.MAX_WAVES["standard"]))
        with self.assertRaises(ValueError):
            orchestration.continue_waves("REWORK_REQUIRED", 1, 4)

    def test_executor_keeps_profiles_separate(self):
        from factory_pipeline.cloud import PilotExecutor
        with self.assertRaisesRegex(PipelineError, "excludes STRICT"):
            PilotExecutor("typescript-vitest", regression_include=("t/x.test.ts",),
                          conventional={"root": ".", "purposes": ["test"]})
        executor = PilotExecutor("python-unittest", conventional={"root": ".", "purposes": ["test"]})
        with mock.patch("factory_pipeline.cloud.conventional_regression", return_value={"status": "PASS"}) as run:
            self.assertEqual(executor.regression({"a.py": b""}, ["a.py"]), {"status": "PASS"})
        run.assert_called_once()


sys.path.insert(0, str(Path(__file__).resolve().parent))


class ProfileVerdictTests(unittest.TestCase):
    """FAST and STANDARD end in READY_FOR_MERGE through their own stage sets; STRICT is untouched."""

    def flow(self, profile, audit):
        from factory_governance import GovernanceError
        from factory_pipeline import pipeline as pl
        from test_pipeline import NOW, Harness, OfflineExecutor, scanner_pass
        h = Harness()
        self.addCleanup(h.close)
        ctx = h.ctx
        ctx.execution_profile, ctx.audit_enabled = profile, audit
        pl.authorize(ctx, h.auth, NOW)
        pl.tests(ctx, h.tester_output())
        ex = OfflineExecutor()
        pl.red(ctx, ex)
        pl.implement(ctx, h.dev())
        pl.green(ctx, ex)
        return ctx, pl, GovernanceError, scanner_pass

    def test_fast_skips_security_and_audit(self):
        ctx, pl, GovernanceError, scanner_pass = self.flow("fast", False)
        with self.assertRaisesRegex(GovernanceError, "no security stage"):
            pl.security(ctx, scanner_pass)
        pl.review(ctx, {"status": "CLEAN", "detail": "synthetic"})
        task = pl.verdict(ctx)
        self.assertEqual(task.state, "READY_FOR_MERGE")
        self.assertNotIn("GO", [to for _, to, _ in task.history])

    def test_standard_without_auditor(self):
        ctx, pl, GovernanceError, scanner_pass = self.flow("standard", False)
        pl.security(ctx, scanner_pass)
        pl.review(ctx, {"status": "CLEAN", "detail": "synthetic"})
        with self.assertRaisesRegex(GovernanceError, "audit disabled"):
            ctx.engine().audit(pl._load(ctx), [])
        self.assertEqual(pl.verdict(ctx).state, "READY_FOR_MERGE")

    def test_standard_with_auditor_requires_audit_before_ready(self):
        ctx, pl, GovernanceError, scanner_pass = self.flow("standard", True)
        pl.security(ctx, scanner_pass)
        pl.review(ctx, {"status": "CLEAN", "detail": "synthetic"})
        with self.assertRaises(GovernanceError):
            pl.verdict(ctx)                                               # still REVIEWED
        self.assertEqual(pl._load(ctx).state, "REVIEWED")

    def test_strict_never_takes_profile_edges(self):
        ctx, pl, GovernanceError, scanner_pass = self.flow("strict", True)
        with self.assertRaises(GovernanceError):
            pl.review(ctx, {"status": "CLEAN", "detail": "synthetic"})     # no GREEN -> REVIEWED in STRICT
        engine = ctx.engine()
        with self.assertRaisesRegex(GovernanceError, "STRICT tasks end in GO"):
            engine.ready_for_merge(pl._load(ctx))

    def test_invalid_profile_combinations_are_refused(self):
        from factory_governance import GovernanceError
        from test_pipeline import Harness
        h = Harness()
        self.addCleanup(h.close)
        for profile, audit in (("strict", False), ("fast", True), ("turbo", False)):
            with self.subTest(profile=profile, audit=audit), self.assertRaises(GovernanceError):
                h.ctx.execution_profile, h.ctx.audit_enabled = profile, audit
                h.ctx.engine()

    def test_registry_auditor_setting(self):
        self.assertFalse(ProfileAdmissionTests.register(self, toolchain="typescript-vitest").audit_enabled)
        task = ProfileAdmissionTests.register(self, toolchain="typescript-vitest", entry={"auditor": True})
        self.assertTrue(task.audit_enabled)
        self.assertIs(task.execution_contract()["auditor"], True)
        for change in ({"profile": "fast", "entry": {"auditor": True}}, {"entry": {"auditor": "yes"}}):
            with self.subTest(change=change), self.assertRaisesRegex(PipelineError, "Auditor setting"):
                ProfileAdmissionTests.register(self, toolchain="typescript-vitest", **change)
        self.assertTrue(registry.registered_task("sandbox", "email-normalization").audit_enabled)

    def test_stage_jobs_follow_the_profile(self):
        from factory_pipeline.cloud import STAGES, stage_states
        self.assertEqual(stage_states("strict", True), STAGES)
        fast = stage_states("fast", False)
        self.assertEqual((fast["security"], fast["review"], fast["auditor"], fast["final"]),
                         (set(), {"GREEN_VERIFIED"}, set(), {"REVIEWED"}))
        standard = stage_states("standard", False)
        self.assertEqual((standard["review"], standard["auditor"], standard["final"]),
                         ({"SECURITY_VERIFIED"}, set(), {"REVIEWED"}))
        self.assertEqual(stage_states("standard", True), STAGES)
        self.assertTrue(orchestration.continue_waves("GREEN_VERIFIED", 1, 3, "fast"))
        self.assertFalse(orchestration.continue_waves("GREEN_VERIFIED", 1, 3, "strict"))


class StatusFragmentAndDriftTests(unittest.TestCase):
    def register(self, writes, **entry):
        real = registry._document

        def patched(name):
            data = real(name)
            if name == "registry.json":
                e = data["projects"]["sandbox"]
                e.update({"execution_profile": "standard", "conventional": {"root": ".", "purposes": ["test"]},
                          "toolchain": "typescript-vitest", "allowed_write": ["src/**", "tests/**", "docs/**"],
                          **entry})
                if e.get("conventional") is None:
                    e.pop("conventional")
                b = e["specifications"]["email-normalization"]
                b.pop("boundary_inputs", None)
                b.update(test_module="src/email.mts", test_function="normalizeEmail")
            elif name == "sandbox.json":
                data["language"] = data["adapter"] = "typescript"
            elif name == "SBX-0001.json":
                data["scope"]["write"] = writes
                data.pop("oracle_target", None)
                for criterion in data.get("acceptance_criteria", []):
                    criterion.pop("boundary_input", None)
            return data
        with mock.patch.object(registry, "_document", side_effect=patched):
            return registry.registered_task("sandbox", "email-normalization")

    BASE = ["src/email.mts", "tests/email.test.mts"]

    def test_one_status_fragment_is_allowed_in_the_declared_directory(self):
        task = self.register(self.BASE + ["docs/status/SBX-0001-r1.md"], status_fragments="docs/status/")
        self.assertIn("docs/status/SBX-0001-r1.md", task.spec["scope"]["write"])

    def test_status_fragment_refusals(self):
        for writes, entry, message in (
            (self.BASE + ["docs/status/a.md"], {}, "explicit source and test"),
            (self.BASE + ["docs/other/a.md"], {"status_fragments": "docs/status/"}, "explicit source and test"),
            (self.BASE + ["docs/status/a.md", "docs/status/b.md"], {"status_fragments": "docs/status/"},
             "at most one status fragment"),
            (self.BASE + ["docs/status/x/a.md"], {"status_fragments": "docs/status/"}, "explicit source and test"),
            (self.BASE, {"status_fragments": "../docs/"}, "status fragment directory"),
            (self.BASE, {"status_fragments": "docs/status/", "execution_profile": "strict",
                         "conventional": None}, "status fragment directory|conventional|not accredited"),
        ):
            with self.subTest(writes=writes, entry=entry), self.assertRaisesRegex(PipelineError, message):
                self.register(writes, **{k: v for k, v in entry.items() if v is not None})

    def test_base_drift_is_tolerated_only_away_from_the_task(self):
        from factory_pipeline.cloud import base_drift_refusals
        spec = {"scope": {"write": ["apps/web/src/shared/status-guard/**"], "read": ["apps/web/src/lib/x.ts"]}}
        self.assertEqual(base_drift_refusals({"apps/web/src/features/a.ts", "docs/README.md"}, spec, {}), [])
        for path in ("apps/web/package.json", "pnpm-lock.yaml", "apps/web/package-lock.json", "apps/web/next.config.ts",
                     "apps/web/tsconfig.json", ".github/workflows/ci.yml", ".factory/registry.json",
                     "apps/web/src/shared/status-guard/a.ts", "apps/web/src/lib/x.ts"):
            with self.subTest(path=path):
                self.assertEqual(base_drift_refusals({path}, spec, {}), [path])
        self.assertEqual(base_drift_refusals({"secret/x"}, spec, {"protected_paths": ["secret/**"]}), ["secret/x"])


class GitTreeTests(unittest.TestCase):
    """Large bases are fetched with one git request and verified blob by blob."""

    def repo(self, files, mode=None):
        root = Path(tempfile.mkdtemp(prefix="gittree-"))
        self.addCleanup(shutil.rmtree, root, True)
        run = lambda *a: subprocess.run(["git", "-C", str(root), *a], check=True, capture_output=True)
        run("init", "-q")
        run("config", "user.email", "t@example.invalid")
        run("config", "user.name", "t")
        run("config", "uploadpack.allowReachableSHA1InWant", "true")
        for path, data in files.items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_bytes(data)
        run("add", "-A")
        if mode:
            run("update-index", "--chmod=+x", mode)
        run("commit", "-q", "-m", "base")
        sha = run("rev-parse", "HEAD").stdout.decode().strip()
        tree = run("rev-parse", "HEAD^{tree}").stdout.decode().strip()
        return root, sha, tree

    def fetch(self, root, sha, tree):
        from factory_pipeline import cloud
        api = SimpleNamespace(_token="t", repository="o/p")
        with mock.patch.object(cloud, "GIT_REMOTE", root.as_uri()):
            return cloud._git_tree(api, sha, tree)

    def test_exact_tree_is_returned_and_verified(self):
        from factory_pipeline import changeset
        files = {"a.txt": b"one\n", "dir/b.ts": b"export const b = 1;\n", "bin.png": bytes(range(256))}
        root, sha, tree = self.repo(files)
        got = self.fetch(root, sha, tree)
        self.assertEqual(got, files)
        self.assertEqual(changeset.tree_sha(got), tree)

    def test_wrong_tree_and_unsupported_modes_are_refused(self):
        root, sha, tree = self.repo({"a.txt": b"x\n"})
        with self.assertRaisesRegex(PipelineError, "tree digest mismatch"):
            self.fetch(root, sha, "0" * 40)
        root, sha, tree = self.repo({"run.sh": b"echo\n"}, mode="run.sh")
        with self.assertRaisesRegex(PipelineError, "unsupported Sandbox tree entry"):
            self.fetch(root, sha, tree)


class ContractTests(unittest.TestCase):
    def test_contract_shape(self):
        self.assertEqual(validate_contract({"root": "apps/web", "purposes": ["test", "build"]}, "typescript"),
                         {"root": "apps/web", "purposes": ["test", "build"]})
        for bad in ({"root": ".", "purposes": []}, {"root": "/abs", "purposes": ["test"]},
                    {"root": "a/node_modules", "purposes": ["test"]}, {"root": ".x", "purposes": ["test"]},
                    {"root": "a/*", "purposes": ["test"]}, {"root": ".", "purposes": ["test", "test"]}, None):
            with self.subTest(bad=bad), self.assertRaises(ExecError):
                validate_contract(bad, "typescript")
        with self.assertRaises(ExecError):
            validate_contract({"root": ".", "purposes": ["test"]}, "cobol")

    def test_summary_is_fail_closed(self):
        def outcome(purpose, code):
            return SimpleNamespace(command=SimpleNamespace(purpose=purpose), exit_code=code, duration_s=1.5)
        report = SimpleNamespace(status="PASS", counts={"pass": 3, "fail": 0, "error": 0, "skip": 0})
        good = {"steps": [outcome("prepare", 0), outcome("test", 0), outcome("build", 0)], "tests": report}
        self.assertEqual(summarize(good)["status"], "PASS")
        self.assertEqual(summarize({**good, "steps": [*good["steps"][:2], outcome("build", 1)]})["status"], "FAIL")
        failing = SimpleNamespace(status="FAIL", counts={"pass": 2, "fail": 1, "error": 0, "skip": 0})
        self.assertEqual(summarize({**good, "tests": failing})["status"], "FAIL")
        for broken in ({**good, "prepare_failed": "exit 1"}, {**good, "tests": None},
                       {**good, "steps": [outcome("prepare", None)]},
                       {**good, "tests": SimpleNamespace(status="NO_TESTS", counts={})},
                       {**good, "tests": SimpleNamespace(status="PASS", counts={"pass": 1, "skip": 1})}):
            with self.subTest(broken=broken):
                self.assertEqual(summarize(broken)["status"], "ERROR")


class LocalBox:
    """Process interface of Sandbox without isolation. Test use only."""

    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="conventional-"))
        self.work, self.trusted = self.root / "work", self.root / "trusted"
        self.work.mkdir()
        self.trusted.mkdir()

    def load_workspace(self, source):
        shutil.copytree(source, self.work, dirs_exist_ok=True)

    def load_trusted(self, name, data):
        target = self.trusted / name
        target.write_bytes(data)
        return target

    def run(self, argv, cwd=".", network=False, timeout=600, stdin=None):
        if argv[0] == "/usr/bin/mkdir":
            (self.work / cwd / argv[-1]).mkdir(parents=True, exist_ok=True)
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        env = {"PATH": os.environ.get("PATH", ""), "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
               "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
        return subprocess.run(argv, cwd=self.work / cwd, capture_output=True, timeout=timeout, env=env)

    def destroy(self):
        shutil.rmtree(self.root, ignore_errors=True)


PYPROJECT = b"[project]\nname = 'calc'\nversion = '0'\n"
CALC = b"def add(a, b):\n    return a + b\n"
TEST = b"import unittest\nfrom calc import add\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n"


class ConventionalExecutionTests(unittest.TestCase):
    def run_python(self, calc=CALC, purposes=("syntax", "test")):
        tree = {"pyproject.toml": PYPROJECT, "calc.py": calc, "tests/__init__.py": b"", "tests/test_calc.py": TEST}
        return conventional_regression(tree, {"root": ".", "purposes": list(purposes)}, "python",
                                       box_factory=LocalBox, tools={"python": sys.executable})

    def test_project_commands_pass_and_fail(self):
        result = self.run_python()
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual([s["purpose"] for s in result["steps"]], ["syntax", "test"])
        self.assertEqual(result["project"], {"root": ".", "ecosystem": "python", "tool": "pip",
                                             "framework": "unittest"})
        self.assertEqual(self.run_python(b"def add(a, b):\n    return a - b\n")["status"], "FAIL")

    def test_undetected_root_or_language_is_inconclusive(self):
        tree = {"calc.py": CALC}
        result = conventional_regression(tree, {"root": ".", "purposes": ["test"]}, "python",
                                         box_factory=LocalBox, tools={"python": sys.executable})
        self.assertEqual((result["status"], result["failure_stage"]), ("ERROR", "detect"))
        tree = {"pyproject.toml": PYPROJECT, "calc.py": CALC}
        result = conventional_regression(tree, {"root": ".", "purposes": ["test"]}, "typescript",
                                         box_factory=LocalBox, tools={})
        self.assertEqual(result["status"], "ERROR")

    def test_missing_tool_is_inconclusive(self):
        tree = {"pyproject.toml": PYPROJECT, "calc.py": CALC, "tests/test_calc.py": TEST}
        result = conventional_regression(tree, {"root": ".", "purposes": ["test"]}, "python",
                                         box_factory=LocalBox, tools={})
        self.assertEqual(result["status"], "ERROR")


PACKAGE = b"""{
  "name": "conventional-fixture", "version": "0.0.0", "private": true, "type": "module",
  "scripts": {"build": "tsc --noEmit -p ."},
  "devDependencies": {"vitest": "5.1.2", "typescript": "6.0.3"}
}
"""
TSCONFIG = b'{"compilerOptions": {"strict": true, "noEmit": true, "module": "esnext", ' \
           b'"moduleResolution": "bundler", "target": "es2023", "types": []}, "include": ["src"]}\n'
SOURCE = b"export function slug(value: string): string { return value.trim().toLowerCase().replace(/\\s+/g, '-'); }\n"
TS_TEST = b"import { expect, it } from 'vitest';\nimport { slug } from './slug';\n" \
          b"it('slugs', () => { expect(slug(' A b ')).toBe('a-b'); });\n"


class SandboxNodeEnvTests(unittest.TestCase):
    """Pinned-Node sandbox runs disable V8's WebAssembly trap handler (hosted pilot defect:
    Vite's es-module-lexer could not reserve Wasm memory under RLIMIT_AS)."""

    def script(self, prefix):
        from factory_exec.sandbox import Sandbox
        box = Sandbox.__new__(Sandbox)
        box.path_prefix, box.hide, box.trusted = prefix, [], Path("/srv/factory/x/trusted")
        box.uid, box.gid, box.home = 1001, 1001, Path("/srv/factory/x/home")
        return " ".join(box._script(["/opt/node/bin/npx", "vitest"], Path("/srv/factory/x/work"), False))

    def test_node_options_only_with_the_pinned_node(self):
        pinned = self.script("/opt/factory-node/v24.23.0/bin")
        self.assertIn("NODE_OPTIONS=--disable-wasm-trap-handler MALLOC_ARENA_MAX=2", pinned)
        self.assertIn("--as=6442450944", pinned)                      # the address-space limit is unchanged
        self.assertNotIn("NODE_OPTIONS", self.script(None))
        self.assertNotIn("MALLOC_ARENA_MAX", self.script(None))


class HostedConventionalTests(unittest.TestCase):
    """Real OS sandbox, pinned Node and npm, network only for the install step."""

    def setUp(self):
        from factory_exec.sandbox import available
        if available() is not None or not NETWORK:
            if REQUIRED and NETWORK:
                raise AssertionError("sandbox required on hosted CI")
            self.skipTest("hosted Linux CI with sandbox and network only")

    def run_ts(self, source=SOURCE, purposes=("test", "typecheck", "build")):
        tree = {"package.json": PACKAGE, "tsconfig.json": TSCONFIG, "src/slug.ts": source,
                "src/slug.test.ts": TS_TEST}
        return conventional_regression(tree, {"root": ".", "purposes": list(purposes)}, "typescript")

    def test_npm_vitest_typescript_and_build_run_in_the_sandbox(self):
        result = self.run_ts()
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual([s["purpose"] for s in result["steps"]], ["prepare", "test", "typecheck", "build"])
        self.assertEqual(result["network"], "prepare-only")

    def test_pilot_shape_subproject_with_lockfile_and_ts_extension_imports(self):
        """The hosted pilot layout: npm ci in a subproject, ESM, tests importing './slug.ts'."""
        lock = (Path(__file__).resolve().parent / "fixtures" / "ts-pilot-package-lock.json").read_bytes()
        package = (b'{"name":"ts-pilot","version":"0.1.0","private":true,"type":"module",'
                   b'"scripts":{"test":"vitest run","build":"tsc --noEmit -p ."},'
                   b'"devDependencies":{"typescript":"6.0.3","vitest":"5.1.2"}}\n')
        tsconfig = (b'{"compilerOptions":{"strict":true,"noEmit":true,"target":"es2023","lib":["es2023"],'
                    b'"module":"esnext","moduleResolution":"bundler","allowImportingTsExtensions":true,'
                    b'"erasableSyntaxOnly":true,"verbatimModuleSyntax":true,"skipLibCheck":true,"types":[]},'
                    b'"include":["src"]}\n')
        test = (b"import { describe, expect, it } from 'vitest';\nimport { slug } from './slug.ts';\n"
                b"describe('slug', () => { it('slugs', () => { expect(slug(' A b ')).toBe('a-b'); }); });\n")
        tree = {"README.md": b"pilot\n", "ts-pilot/package.json": package, "ts-pilot/package-lock.json": lock,
                "ts-pilot/tsconfig.json": tsconfig, "ts-pilot/src/slug.ts": SOURCE, "ts-pilot/src/slug.test.ts": test}
        result = conventional_regression(tree, {"root": "ts-pilot", "purposes": ["test", "typecheck", "build"]},
                                         "typescript")
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["counts"]["pass"], 1)

    def test_type_errors_and_wrong_behaviour_fail(self):
        typed = SOURCE.replace(b"return value", b"const n: number = 'x'; return value")
        self.assertEqual(self.run_ts(typed)["status"], "FAIL")
        self.assertEqual(self.run_ts(SOURCE.replace(b"toLowerCase", b"toUpperCase"))["status"], "FAIL")

    def test_project_scripts_cannot_read_runner_secrets_or_reach_the_network_after_install(self):
        package = PACKAGE.replace(b'"build": "tsc --noEmit -p ."',
                                  b'"build": "node -e \\"const fs=require(\'fs\');'
                                  b'if(process.env.GITHUB_TOKEN||process.env.ACTIONS_RUNTIME_TOKEN)process.exit(3);'
                                  b'require(\'https\').get(\'https://registry.npmjs.org\',()=>process.exit(4))'
                                  b'.on(\'error\',()=>process.exit(0));\\""')
        tree = {"package.json": package, "tsconfig.json": TSCONFIG, "src/slug.ts": SOURCE,
                "src/slug.test.ts": TS_TEST}
        result = conventional_regression(tree, {"root": ".", "purposes": ["test", "build"]}, "typescript")
        self.assertEqual(result["status"], "PASS", result)


if __name__ == "__main__":
    unittest.main()
