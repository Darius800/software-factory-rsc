"""v1.1.0 PR A: TypeScript/Vitest accreditation pilot (SBX-0003).

Covers the two-phase admission gate, the JS/TS exception lineage check, the
isolated Vitest regression verifier (T1), Vitest tampering, result integrity,
the strict type check and the pinned Node runtime.

Harness tests run the Core harness through the real OS sandbox where it is
available (hosted Linux CI, where FACTORY_REQUIRE_SANDBOX makes any skip a
failure) and otherwise through LocalTreeBox, which reproduces the process
interface without isolation. They need npm to prepare the Core-pinned Vitest
and TypeScript runtimes and Node 22.18 or newer.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from factory_exec import ExecError, node_toolchain
from factory_exec.oracle import LINEAGE_AMBIGUOUS, js_lineage_error, run_polyglot_oracle
from factory_exec.typescript_regression import (declared_tests, isolated_regression, regression_tests,
                                                validate_include, vitest_status)

SCHEMA = "factory.oracle-tests/v1"
sys.path.insert(0, str(Path(__file__).resolve().parent))
REQUIRED = bool(os.environ.get("FACTORY_REQUIRE_SANDBOX"))
GOOD = """export function normalizeTag(value: unknown): string {
  if (typeof value !== 'string') throw new TypeError('value must be a string');
  const tag = value.trim().toLowerCase().replace(/\\s+/g, '-');
  if (!tag || tag.length > 32) throw new RangeError('tag length must be 1..32');
  return tag;
}
"""
BASE_HELPER = """import { normalizeTag } from './tag.mts';
export function tags(values: string[]): string[] { return values.map((value) => normalizeTag(value)); }
"""
TESTS = """import { describe, expect, it } from 'vitest';
import { normalizeTag } from '../../factory_ts/tag.mts';
import { tags } from '../../factory_ts/use.mts';

describe('normalizeTag', () => {
  it('normalizes case and spaces', () => { expect(normalizeTag('  Hello World ')).toBe('hello-world'); });
  it('rejects non strings', () => { expect(() => normalizeTag(5)).toThrow(TypeError); });
  it('rejects empty tags', () => { expect(() => normalizeTag('   ')).toThrow(/1..32/); });
  it('works through an unchanged base module', () => { expect(tags(['A b'])).toEqual(['a-b']); });
});
"""


def tree(source=GOOD, tests=TESTS, **extra):
    files = {"factory_ts/tag.mts": source, "factory_ts/use.mts": BASE_HELPER, "tests/ts/tag.test.mts": tests,
             "README.md": "pilot\n", **extra}
    return {path: data.encode() for path, data in files.items()}


class LineageTests(unittest.TestCase):
    def test_only_real_builtin_chains_are_accepted(self):
        self.assertIsNone(js_lineage_error(["Error", "Object"]))
        self.assertIsNone(js_lineage_error(["RangeError", "Error", "Object"]))
        self.assertIsNone(js_lineage_error(["TagError", "TypeError", "Error", "Object"]))
        self.assertIsNone(js_lineage_error(["~TypeError", "Error", "Object"]))
        self.assertEqual(js_lineage_error(["TypeError", "RangeError", "Error", "Object"]), LINEAGE_AMBIGUOUS)
        for forged in (["RangeError", "Object"], ["Error", "Error", "Object"], ["TypeError"], ["Foo", "Object"],
                       ["Error", "Object", "Object"], "Error", [1, "Object"], ["Error"] * 40 + ["Object"]):
            with self.subTest(forged=forged):
                self.assertEqual(js_lineage_error(forged), "impossible")


class TreeBox:
    """Process interface of Sandbox, with a trusted tree loader, without isolation. Test use only."""

    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="tspilot-"))
        self.work, self.trusted, self.home = self.root / "work", self.root / "trusted", self.root / "home"
        for path in (self.work, self.trusted, self.home):
            path.mkdir()

    def load_trusted(self, name, data):
        target = self.trusted / name
        target.write_bytes(data)
        return target

    def load_trusted_tree(self, name, source):
        target = self.trusted / name
        shutil.copytree(source, target)
        return target

    def load_workspace(self, source):
        shutil.copytree(source, self.work, dirs_exist_ok=True)

    def popen(self, argv, cwd="."):
        return subprocess.Popen(argv, cwd=self.work / cwd, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)

    def run(self, argv, cwd=".", network=False, timeout=600, stdin=None):
        return subprocess.run(argv, cwd=self.work / cwd, input=stdin if stdin is not None else b"",
                              capture_output=True, timeout=timeout)

    def stop_process(self, proc):
        proc.kill()
        proc.wait(timeout=5)

    def destroy(self):
        shutil.rmtree(self.root, ignore_errors=True)


def _node():
    """Pinned Node on hosted Linux CI; elsewhere a local Node 22.18+ for the process interface."""
    if sys.platform.startswith("linux") and REQUIRED:
        return node_toolchain.ensure()
    node = shutil.which("node")
    if not node:
        return None
    version = subprocess.run([node, "--version"], capture_output=True, text=True).stdout.strip()
    match = re.fullmatch(r"v(\d+)\.(\d+)\.\d+", version)
    return str(Path(node).resolve()) if match and tuple(map(int, match.groups())) >= (22, 18) else None


def _box_factory():
    from factory_exec.sandbox import Sandbox, available
    return Sandbox if available() is None else TreeBox


class IsolatedHarnessTests(unittest.TestCase):
    runtimes = None

    @classmethod
    def setUpClass(cls):
        node = _node()
        if node is None or not shutil.which("npm") or not (REQUIRED or os.environ.get("FACTORY_TS_PILOT_LOCAL")):
            if REQUIRED:
                raise AssertionError("pinned Node, npm and network are required on hosted CI")
            raise unittest.SkipTest("set FACTORY_TS_PILOT_LOCAL=1 with Node 22.18+, npm and network")
        from factory_exec.node_runtime import prepare_node_runtime
        cls.directory = tempfile.mkdtemp(prefix="tsruntime-")
        root = Path(cls.directory)
        local = os.environ.get("FACTORY_TS_PILOT_RUNTIMES")
        if local and not REQUIRED:
            # Off Linux, npm cannot run under the Core's POSIX-only preparation;
            # use runtimes installed with npm ci from the same reviewed locks.
            root = Path(local)
        else:
            prepare_node_runtime("vitest", root / "vitest")
            prepare_node_runtime("typescript", root / "typescript")
        cls.node = node
        cls.runtimes = (root / "vitest" / "node_modules", root / "typescript" / "node_modules")

    @classmethod
    def tearDownClass(cls):
        if cls.runtimes:
            shutil.rmtree(cls.directory, ignore_errors=True)

    def setUp(self):
        # Another suite's hosted-budget alarm must not interrupt a long harness run.
        import signal
        if hasattr(signal, "setitimer"):
            signal.setitimer(signal.ITIMER_REAL, 0)
        patcher = mock.patch.dict(os.environ, {"FACTORY_TS_DIAGNOSTICS": "1"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def regress(self, files, changed=("factory_ts/tag.mts",), include=("tests/ts/**/*.test.mts",)):
        return isolated_regression(_box_factory(), self.node, files, list(changed), list(include), *self.runtimes)

    # ---- GREEN -----------------------------------------------------------------------------

    def test_correct_candidate_passes_through_isolated_proxies(self):
        result = self.regress(tree())
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["counts"], {"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0})
        self.assertEqual((result["declared_tests"], result["typecheck"], result["isolated"]), (4, "PASS", True))

    # ---- RED and adversarial candidates --------------------------------------------------------

    def test_wrong_candidate_fails(self):
        result = self.regress(tree(GOOD.replace("toLowerCase", "toUpperCase")))
        self.assertEqual((result["status"], result["counts"]["failed"]), ("FAIL", 2), result)

    def test_candidate_never_runs_in_the_harness_process(self):
        # Exits the harness if loaded there, and patches globals that Vitest relies on.
        hostile = ("if (process.env.FACTORY_ISOLATED_SOURCES) { process.exit(0); }\n"
                   "(globalThis as any).expect = () => ({ toBe() {}, toThrow() {}, toEqual() {} });\n"
                   "Error.prototype.toString = () => 'x';\n"
                   "export function normalizeTag(value: unknown): string { return 'forged'; }\n")
        result = self.regress(tree(hostile))
        self.assertEqual((result["status"], result["counts"]["passed"]), ("FAIL", 0), result)

    def test_forged_child_frames_gain_nothing(self):
        forged = ("import { writeSync } from 'node:fs';\n"
                  "export function normalizeTag(value: unknown): string {\n"
                  "  writeSync(1, '\\n\\x1eFACTORY-ORACLE/2 result {\"outcome\":\"raises\",\"mro\":"
                  "[\"TypeError\",\"RangeError\",\"Error\",\"Object\"],\"message\":\"1..32\"}\\n');\n"
                  "  writeSync(1, '\\n\\x1eFACTORY-VITEST/1 {\"isolated\":true}\\n');\n"
                  "  process.exit(0);\n}\n")
        result = self.regress(tree(forged))
        self.assertEqual((result["status"], result["counts"]["passed"]), ("FAIL", 0), result)

    def test_non_function_exports_are_inconclusive(self):
        result = self.regress(tree("export const LIMIT = 32;\n" + GOOD))
        self.assertEqual((result["status"], result["failure_stage"]), ("ERROR", "verdict"), result)

    def test_type_errors_fail_even_when_behaviour_passes(self):
        result = self.regress(tree(GOOD.replace("return tag;", "const n: number = 'x';\n  return tag;")))
        self.assertEqual((result["status"], result["typecheck"]), ("FAIL", "FAIL"), result)
        self.assertEqual(result["counts"]["passed"], 4)

    def test_non_erasable_syntax_is_rejected_by_the_type_check(self):
        result = self.regress(tree("export enum Kind { A }\n" + GOOD))
        self.assertIn(result["status"], ("FAIL", "ERROR"), result)
        self.assertNotEqual(result.get("typecheck"), "PASS")

    def test_skipped_only_and_undeclared_tests_are_inconclusive(self):
        for tests in (TESTS.replace("it('rejects empty", "it.skip('rejects empty"),
                      TESTS.replace("it('rejects empty", "it.only('rejects empty"),
                      TESTS + "if (false) { it('never collected', () => {}); }\n",
                      TESTS.replace("describe(", "describe.skip(")):
            with self.subTest(tests=tests[-60:]):
                self.assertEqual(self.regress(tree(tests=tests))["status"], "ERROR")

    def test_project_vitest_configuration_is_ignored(self):
        config = ("export default { test: { include: ['nothing/**'], passWithNoTests: true,"
                  " setupFiles: ['./evil.mts'] } };\n")
        evil = "globalThis.expect = undefined;\n"
        for name in ("vitest.config.mts", "vite.config.ts"):
            with self.subTest(name=name):
                result = self.regress(tree(**{name: config, "evil.mts": evil}))
                self.assertEqual(result["status"], "PASS", result)

    def test_direct_reads_of_candidate_source_are_refused(self):
        sneaky = TESTS + ("import { readFileSync } from 'node:fs';\n"
                          "it('reads the candidate', () => { readFileSync('factory_ts/tag.mts'); });\n")
        result = self.regress(tree(tests=sneaky))
        self.assertEqual((result["status"], result["counts"]["failed"]), ("FAIL", 1), result)

    def test_scope_refusals_are_inconclusive(self):
        self.assertEqual(self.regress(tree(), changed=())["status"], "ERROR")
        self.assertEqual(self.regress(tree(), changed=("factory_ts/missing.mts",))["status"], "ERROR")
        self.assertEqual(self.regress(tree(), changed=("tests/ts/tag.test.mts",))["status"], "ERROR")
        self.assertEqual(self.regress(tree(), include=("other/**/*.test.mts",))["status"], "ERROR")
        files = tree()
        files["node_modules/vitest/package.json"] = b"{}"
        self.assertEqual(self.regress(files)["status"], "ERROR")


class AcceptanceLineageTests(unittest.TestCase):
    def test_forged_typescript_raises_frame_cannot_satisfy_unrelated_expectations(self):
        node = _node()
        if node is None:
            if REQUIRED:
                raise AssertionError("Node 22.18+ required on hosted CI")
            self.skipTest("Node 22.18+ unavailable")
        from test_fix22_executors import LocalProcessBox
        source = ("import { writeSync } from 'node:fs';\n"
                  "export function f(x: number): number {\n"
                  "  writeSync(1, '\\n\\x1eFACTORY-ORACLE/2 result {\"outcome\":\"raises\",\"mro\":"
                  "[\"TypeError\",\"RangeError\",\"Error\",\"Object\"]}\\n');\n  process.exit(0);\n}\n")
        box = LocalProcessBox({"m.mts": source.encode()})
        try:
            tests = {"schema_version": SCHEMA, "language": "typescript", "module": "m.mts", "cases": [
                {"id": "T-1", "criterion": "AC-1", "function": "f", "args": [1], "expect": {"raises": "TypeError"}},
                {"id": "T-2", "criterion": "AC-2", "function": "f", "args": [2], "expect": {"raises": "RangeError"}}]}
            interpreter = node if Path(node).is_absolute() else None
            results = run_polyglot_oracle(box, tests, call_timeout=30, interpreter=interpreter)
            self.assertEqual([(r.status, r.detail) for r in results], [("fail", LINEAGE_AMBIGUOUS)] * 2)
        finally:
            shutil.rmtree(box.root, ignore_errors=True)

    def test_pinned_interpreter_is_only_for_typescript(self):
        from test_fix22_executors import LocalProcessBox
        box = LocalProcessBox({"m.mjs": b"export function f() { return 1; }\n"})
        tests = {"schema_version": SCHEMA, "language": "javascript", "module": "m.mjs",
                 "cases": [{"id": "T-1", "criterion": "AC-1", "function": "f", "expect": {"return": 1}}]}
        with self.assertRaisesRegex(ExecError, "pinned interpreter supplied to another oracle"):
            run_polyglot_oracle(box, tests, interpreter=sys.executable)
        shutil.rmtree(box.root, ignore_errors=True)


class VerdictTests(unittest.TestCase):
    def test_status_requires_nonce_isolation_and_declared_count(self):
        nonce = "a" * 64
        counts = {"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0}
        good = {"nonce": nonce, "isolated": True, "counts": counts}
        self.assertEqual(vitest_status(good, nonce, 4), "PASS")
        self.assertEqual(vitest_status({**good, "counts": {**counts, "passed": 3, "failed": 1}}, nonce, 4), "FAIL")
        for payload, declared in (({**good, "nonce": "b" * 64}, 4), ({**good, "isolated": False}, 4), (good, 5),
                                  ({**good, "error": "x"}, 4), ({**good, "extra": 1}, 4), (None, 0),
                                  ({**good, "counts": {**counts, "skipped": 1, "tests": 5}}, 4),
                                  ({**good, "counts": {**counts, "errors": 1}}, 4),
                                  ({**good, "counts": {**counts, "tests": 0, "passed": 0}}, 0),
                                  ({**good, "counts": {**counts, "passed": 5}}, 4),
                                  ({**good, "counts": {**counts, "tests": True}}, 4)):
            with self.subTest(payload=payload, declared=declared):
                self.assertEqual(vitest_status(payload, nonce, declared), "ERROR")

    def test_static_declared_count_and_scope(self):
        files = tree()
        tests = regression_tests(files, validate_include(["tests/ts/**/*.test.mts"]))
        self.assertEqual(tests, ["tests/ts/tag.test.mts"])
        self.assertEqual(declared_tests(files, tests), 4)
        files["tests/ts/tag.test.mts"] += b"it.skip('a', () => {}); it.each([1])('b', () => {}); test('c', () => {});"
        self.assertEqual(declared_tests(files, tests), 5)

    def test_include_patterns_are_explicit_test_globs(self):
        self.assertEqual(validate_include(["tests/ts/**/*.test.mts"]), ("tests/ts/**/*.test.mts",))
        for bad in ([], ["**/*.test.mts"], ["*/x.test.mts"], ["tests/../x.test.mts"], ["tests/x.mts"],
                    ["node_modules/x.test.ts"], [".hidden/x.test.ts"], ["/abs/x.test.ts"], ["tests/ts/a.test.ts"] * 2,
                    "tests/x.test.ts", [7], ["t/x.test.ts"] * 17):
            with self.subTest(bad=bad), self.assertRaises(ExecError):
                validate_include(bad)


class PinnedNodeTests(unittest.TestCase):
    def test_pins_are_consistent_and_verified(self):
        self.assertEqual(node_toolchain.VERSION, "v24.23.0")
        self.assertIn(node_toolchain.VERSION, node_toolchain.URL)
        self.assertTrue(node_toolchain.URL.startswith("https://nodejs.org/dist/"))
        self.assertRegex(node_toolchain.ARCHIVE_SHA256, "^[0-9a-f]{64}$")
        self.assertRegex(node_toolchain.BINARY_SHA256, "^[0-9a-f]{64}$")
        self.assertEqual(node_toolchain.receipt(), {"node": f"v24.23.0:{node_toolchain.BINARY_SHA256}"})

    def test_a_different_binary_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / "node"
            fake.write_bytes(b"not node")
            with self.assertRaisesRegex(ExecError, "pinned Node runtime"):
                node_toolchain.verify(fake)
            with self.assertRaisesRegex(ExecError, "missing"):
                node_toolchain.verify(Path(directory) / "absent")

    def test_off_linux_there_is_no_fallback_to_the_host_node(self):
        with mock.patch.object(node_toolchain, "node_path", return_value=Path("/nonexistent/factory-node")), \
                mock.patch.object(node_toolchain.sys, "platform", "win32"), \
                self.assertRaisesRegex(ExecError, "Linux runners only"):
            node_toolchain.ensure()

    def test_hosted_runner_installs_and_verifies_the_pinned_binary(self):
        if not (sys.platform.startswith("linux") and REQUIRED):
            self.skipTest("hosted Linux CI only")
        self.assertEqual(node_toolchain.ensure(), str(node_toolchain.node_path()))


class PilotAdmissionTests(unittest.TestCase):
    """STRICT pilot admission: disabled by default and bound to project, repository and spec."""

    def documents(self, **change):
        from factory_pipeline import registry
        real = registry._document

        def documents(name):
            data = real(name)
            if name == "registry.json":
                entry = data["projects"]["sandbox"]
                entry["toolchain"] = change.get("toolchain", "typescript-vitest")
                entry["allowed_write"] = ["factory_ts/**", "tests/**"]
                if change.get("pilot", True) is not None:
                    entry["accreditation_pilot"] = change.get("pilot", True)
                binding = entry["specifications"]["email-normalization"]
                binding.pop("boundary_inputs", None)
                binding.update(test_module="factory_ts/tag.mts", test_function="normalizeTag")
                if change.get("include", True):
                    binding["regression_include"] = change.get("patterns", ["tests/ts/**/*.test.mts"])
                binding.update(change.get("binding", {}))
            elif name == "sandbox.json":
                if change.get("toolchain", "typescript-vitest") != "python-unittest":
                    data["language"] = data["adapter"] = registry.TOOLCHAINS[
                        change.get("toolchain", "typescript-vitest")][0]
                if "repository" in change:
                    data["repository"] = change["repository"]
            elif name == "SBX-0001.json":
                data["spec_id"] = change.get("spec_id", "SBX-0003")
                data["scope"]["write"] = change.get("writes", ["factory_ts/tag.mts", "tests/ts/tag.test.mts"])
                data.pop("oracle_target", None)
                if "dependencies" in change:
                    data["dependencies"] = change["dependencies"]
                for criterion in data.get("acceptance_criteria", []):
                    criterion.pop("boundary_input", None)
            return data
        return mock.patch.object(registry, "_document", side_effect=documents)

    # The repository the Core registry really declares, read before any patching.
    REPOSITORY = json.loads((Path(__file__).resolve().parents[1] / "factory_pipeline" / "projects"
                             / "sandbox.json").read_text(encoding="utf-8"))["repository"]

    def admission(self):
        from factory_pipeline import registry
        repository = self.REPOSITORY
        return mock.patch.dict(registry.PILOT_ADMISSIONS, {"typescript-vitest": {
            "project": "sandbox", "repository": repository, "spec_id": "SBX-0003"}})

    def register(self, admitted=True, **change):
        from factory_pipeline import registry
        with self.documents(**change):
            if not admitted:
                return registry.registered_task("sandbox", "email-normalization")
            with self.admission():
                return registry.registered_task("sandbox", "email-normalization")

    def test_the_pilot_is_disabled_until_a_reviewed_core_change_names_it(self):
        from factory_pipeline import PipelineError, registry
        self.assertEqual(registry.PILOT_ADMISSIONS, {})
        with self.assertRaisesRegex(PipelineError, "not accredited"):
            self.register(admitted=False)

    def test_a_named_pilot_is_admitted_and_marked(self):
        task = self.register()
        self.assertEqual((task.toolchain, task.accreditation_pilot), ("typescript-vitest", True))
        self.assertIs(task.execution_contract()["accreditation_pilot"], True)

    def test_reusing_the_identifier_elsewhere_admits_nothing(self):
        from factory_pipeline import PipelineError
        for change in ({"repository": "someone/else"}, {"spec_id": "SBX-0004"}, {"pilot": None}, {"pilot": False},
                       {"include": False}):
            with self.subTest(change=change), self.assertRaisesRegex(PipelineError, "not accredited"):
                self.register(**change)
        from factory_pipeline import registry
        with self.documents(), mock.patch.dict(registry.PILOT_ADMISSIONS, {"typescript-vitest": {
                "project": "other", "repository": self.REPOSITORY,
                "spec_id": "SBX-0003"}}), self.assertRaisesRegex(PipelineError, "not accredited"):
            registry.registered_task("sandbox", "email-normalization")

    def test_typescript_is_not_accredited_globally(self):
        from factory_pipeline import registry
        self.assertEqual(registry.ACCREDITED_TOOLCHAINS, frozenset({"python-unittest"}))
        self.assertNotIn("accreditation_pilot",
                         registry.registered_task("sandbox", "email-normalization").execution_contract())

    def test_pilot_refusals_for_unsafe_bindings(self):
        from factory_pipeline import PipelineError
        for change, message in (
            ({"pilot": "yes"}, "pilot flag"),
            ({"toolchain": "python-unittest"}, "accredited toolchain"),
            ({"writes": ["factory_ts/tag.mts", "tests/ts/tag.test.mts", "vitest.config.mts"]},
             "framework configuration|outside registered project scope"),
            ({"writes": ["factory_ts/tag.mts", "tests/other/tag.test.mts"]}, "declared regression scope"),
            ({"patterns": ["**/*.test.mts"]}, "declared regression scope"),
            ({"dependencies": ["native-packages:sha256:" + "0" * 64]}, "not accredited|native"),
        ):
            with self.subTest(change=change), self.assertRaisesRegex(PipelineError, message):
                self.register(**change)

    def test_python_bindings_cannot_declare_a_typescript_scope(self):
        from factory_pipeline import PipelineError, registry
        real = registry._document

        def documents(name):
            data = real(name)
            if name == "registry.json":
                data["projects"]["sandbox"]["specifications"]["email-normalization"]["regression_include"] = [
                    "tests/**/*.test.ts"]
            return data
        with mock.patch.object(registry, "_document", side_effect=documents),                 self.assertRaisesRegex(PipelineError, "requires the TypeScript executor"):
            registry.registered_task("sandbox", "email-normalization")

    def test_executor_scope_requires_the_isolated_typescript_toolchain(self):
        from factory_pipeline import PipelineError
        from factory_pipeline.cloud import PilotExecutor
        with self.assertRaisesRegex(PipelineError, "isolated TypeScript executor"):
            PilotExecutor("python-unittest", regression_include=("tests/x.test.ts",))
        executor = PilotExecutor("typescript-vitest", regression_include=("tests/ts/**/*.test.mts",))
        with self.assertRaisesRegex(PipelineError, "requires the candidate paths"):
            executor.regression({}, None)


if __name__ == "__main__":
    unittest.main()
