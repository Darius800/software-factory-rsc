"""Tests for factory_adapters.

Unit tests: detection, command templates, report parsing, RED/GREEN rules.
RealAdapterTests run each fixture with the real toolchain: GREEN on the
fixture, RED (assertion failure) and ERROR (infrastructure) on modified copies.
A missing toolchain is a SKIP locally; CI sets FACTORY_REQUIRE_ADAPTERS to a
comma list of ecosystems whose skips become failures. Network for dependency
installation is used only when FACTORY_ADAPTER_NETWORK=1.
"""

import os
import subprocess
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from factory_adapters import AdapterError  # noqa: E402
from factory_adapters.base import (  # noqa: E402
    TestCase, TestReport, classify_green, classify_red, detect_projects, normalize, owning_project, parse_jest_json,
    parse_junit,
)
from factory_adapters.run import LocalExecutor, plan, run  # noqa: E402

FIX = REPO_ROOT / "tests" / "fixtures" / "adapters"
REQUIRED = {e for e in os.environ.get("FACTORY_REQUIRE_ADAPTERS", "").split(",") if e}
NETWORK = os.environ.get("FACTORY_ADAPTER_NETWORK") == "1"
EXPECTED = {
    "java_gradle": ("java", "gradle", "junit"), "java_maven": ("java", "maven", "junit"),
    "node_jest": ("node", "npm", "jest"), "node_vitest": ("node", "npm", "vitest"),
    "php_composer": ("php", "composer", "phpunit"), "php_wordpress": ("php", "composer", "none"),
    "python_pytest": ("python", "pip", "pytest"), "python_unittest": ("python", "pip", "unittest"),
}


class DetectionTests(unittest.TestCase):
    def test_each_fixture_detected(self):
        for name, (eco, tool, framework) in EXPECTED.items():
            with self.subTest(name):
                projects = detect_projects(FIX / name)
                self.assertEqual(len(projects), 1, projects)
                p = projects[0]
                self.assertEqual((p.ecosystem, p.tool, p.framework, p.root), (eco, tool, framework, "."))
        self.assertIn("wordpress", detect_projects(FIX / "php_wordpress")[0].features)
        self.assertEqual(detect_projects(FIX / "node_vitest")[0].lockfile, "package-lock.json")


class UnittestJUnitRegressionTests(unittest.TestCase):
    def test_failed_subtest_fails_process_and_appears_in_junit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "test_incident.py"
            report = root / "report.xml"
            source.write_text("""import unittest
class Incident(unittest.TestCase):
    def test_pass_and_subtest_failure(self):
        self.assertTrue(True)
        with self.subTest(case='incident'):
            self.assertEqual(1, 2)
""", encoding="utf-8")
            env = dict(os.environ, PYTHONPATH=str(REPO_ROOT))
            proc = subprocess.run([sys.executable, "-m", "factory_adapters.unittest_junit", str(report),
                                  source.stem], cwd=root, env=env, capture_output=True)
            self.assertEqual(proc.returncode, 1, proc.stderr.decode(errors="replace"))
            xml = report.read_text(encoding="utf-8")
            self.assertIn("<failure", xml)
            self.assertIn("1 != 2", xml)

    def test_monorepo_and_mixed_languages(self):
        projects = detect_projects(FIX)
        self.assertEqual(sorted(p.root for p in projects), sorted(EXPECTED))
        self.assertEqual(owning_project(projects, "node_jest/src/textnorm.js").root, "node_jest")
        self.assertIsNone(owning_project(projects, "README.md"))

    def test_vendor_and_node_modules_ignored(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / "node_modules" / "x").mkdir(parents=True)
            (root / "node_modules" / "x" / "package.json").write_text("{}")
            (root / "vendor" / "y").mkdir(parents=True)
            (root / "vendor" / "y" / "composer.json").write_text("{}")
            self.assertEqual(detect_projects(root), [])


class CommandTemplateTests(unittest.TestCase):
    def test_templates_are_fixed_and_safe(self):
        for name in EXPECTED:
            p = detect_projects(FIX / name)[0]
            for cmd in plan(p, FIX / name):
                with self.subTest(name=name, purpose=cmd.purpose):
                    self.assertNotIn(cmd.argv[0], ("sh", "bash", "cmd", "powershell", "./gradlew", "gradlew"))
                    self.assertFalse(any(";" in a or "&&" in a or "|" in a for a in cmd.argv[1:]
                                         if not a.startswith("(^|")))
                    self.assertEqual(cmd.network, cmd.purpose in ("prepare", "build") and cmd.network)
        npm = [c for c in plan(detect_projects(FIX / "node_jest")[0], FIX) if c.purpose == "prepare"][0]
        self.assertIn("--ignore-scripts", npm.argv)
        composer = [c for c in plan(detect_projects(FIX / "php_composer")[0], FIX / "php_composer")
                    if c.purpose == "prepare"][0]
        self.assertTrue({"--no-scripts", "--no-plugins"} <= set(composer.argv))
        gradle = plan(detect_projects(FIX / "java_gradle")[0], FIX)
        self.assertTrue(all(c.argv[0] == "gradle" for c in gradle))
        test = [c for c in gradle if c.purpose == "test"][0]
        self.assertIn("--offline", test.argv)

    def test_agent_paths_validated(self):
        p = detect_projects(FIX / "python_unittest")[0]
        for bad in ("../escape.py", "/abs.py", "tests/x.py;rm -rf /", "tests\\x.py", "tests/*.py", "tests/x.py\n"):
            with self.subTest(bad), self.assertRaises(AdapterError):
                plan(p, FIX / "python_unittest", tests=[bad])

    def test_yarn_refused(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "package.json").write_text('{"devDependencies": {"jest": "1"}}')
            (Path(t) / "yarn.lock").write_text("")
            with self.assertRaisesRegex(AdapterError, "yarn"):
                plan(detect_projects(Path(t))[0], Path(t))


class ReportTests(unittest.TestCase):
    def write(self, text):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = Path(d) / "r.xml"
        p.write_text(text)
        return p

    def test_junit_statuses(self):
        p = self.write('<testsuite errors="0"><testcase classname="a" name="ok"/>'
                       '<testcase classname="a" name="bad"><failure message="assert"/></testcase>'
                       '<testcase classname="a" name="boom"><error message="ImportError"/></testcase>'
                       '<testcase classname="a" name="sk"><skipped/></testcase></testsuite>')
        self.assertEqual([c.status for c in parse_junit([p])], ["pass", "fail", "error", "skip"])

    def test_suite_level_errors_count_as_errors(self):
        p = self.write('<testsuites><testsuite name="t" errors="1" tests="0"></testsuite></testsuites>')
        self.assertEqual([c.status for c in parse_junit([p])], ["error"])

    def test_dtd_refused(self):
        p = self.write('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><testsuite/>')
        with self.assertRaisesRegex(AdapterError, "DTD"):
            parse_junit([p])

    def test_jest_json(self):
        p = self.write('{"testResults": [{"status": "failed", "assertionResults": ['
                       '{"fullName": "n a", "status": "passed"}, {"fullName": "n b", "status": "failed",'
                       ' "failureMessages": ["x"]}]}, {"status": "failed", "name": "s", "message": "Cannot find module"}]}')
        self.assertEqual(sorted(c.status for c in parse_jest_json(p)), ["error", "fail", "pass"])

    def test_jest_identical_assertions_in_different_suites_remain_distinct(self):
        p = self.write('{"testResults": ['
                       '{"status": "passed", "name": "/repo/one.test.js", "assertionResults": '
                       '[{"fullName": "normalizes input", "status": "passed"}]},'
                       '{"status": "passed", "name": "/repo/two.test.js", "assertionResults": '
                       '[{"fullName": "normalizes input", "status": "passed"}]}]}')
        cases = parse_jest_json(p)
        self.assertEqual(len(cases), 2)
        self.assertEqual(len({case.name for case in cases}), 2)
        self.assertTrue(all(case.status == "pass" for case in cases))

    def test_normalize_and_red_green_rules(self):
        cases = [TestCase("t.a", "fail"), TestCase("t.b", "fail")]
        self.assertEqual(normalize(1, cases).status, "FAIL")
        self.assertEqual(normalize(0, cases).status, "ERROR")            # failures with exit 0
        self.assertEqual(normalize(1, [TestCase("t.a", "pass")]).status, "ERROR")
        self.assertEqual(normalize(None, []).status, "ERROR")
        self.assertEqual(classify_red(normalize(1, cases), ["a", "b"])[0], True)
        self.assertEqual(classify_red(normalize(1, cases), ["a", "c"])[0], False)       # c did not run
        err = normalize(1, [TestCase("t.a", "error")])
        ok, why = classify_red(err, ["a"])
        self.assertFalse(ok)
        self.assertIn("infrastructure error, not RED", why)
        self.assertFalse(classify_red(normalize(1, [TestCase("t.a", "fail"), TestCase("t.b", "pass")]), ["a", "b"])[0])
        self.assertTrue(classify_green(normalize(0, [TestCase("t.a", "pass")]), ["a"])[0])
        self.assertFalse(classify_green(normalize(0, [TestCase("t.a", "skip")]), ["a"])[0])
        self.assertFalse(classify_green(TestReport("FAIL", 1, cases), ["a"])[0])


VARIANTS = {   # implementation file, correct text, RED replacement, ERROR mutation
    "python_unittest": ("textnorm.py", ".strip().lower()", "", "rename"),
    "python_pytest": ("textnorm.py", ".strip().lower()", "", "rename"),
    "node_vitest": ("src/textnorm.js", ".trim().toLowerCase()", "", "delete"),
    "node_jest": ("src/textnorm.js", ".trim().toLowerCase()", "", "delete"),
    "java_maven": ("src/main/java/factory/TextNorm.java", ".trim().toLowerCase(java.util.Locale.ROOT)", "", "syntax"),
    "java_gradle": ("src/main/java/factory/TextNorm.java", ".trim().toLowerCase(java.util.Locale.ROOT)", "", "syntax"),
    "php_composer": ("src/TextNorm.php", "strtolower(trim($value))", "$value", "syntax"),
}
TOOLS = {"python": [], "node": ["npm", "npx"], "java": ["java"], "php": ["php", "composer"]}


class RealAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def copy(self, name, tag):
        dst = Path(self.tmp.name) / f"{name}-{tag}"
        shutil.copytree(FIX / name, dst)
        return dst

    def require(self, name):
        eco = EXPECTED[name][0]
        tools = TOOLS[eco] + {"java_maven": ["mvn"], "java_gradle": ["gradle"]}.get(name, [])
        missing = [t for t in tools if shutil.which(t) is None]
        needs_net = name not in ("python_unittest",)
        reason = f"missing tools {missing}" if missing else ("network disabled" if needs_net and not NETWORK else "")
        if reason:
            if eco in REQUIRED:
                self.fail(f"{name}: required ecosystem cannot run: {reason}")
            self.skipTest(f"{name}: {reason}")

    def outcome(self, root):
        p = detect_projects(root)[0]
        return run(p, root, LocalExecutor(), purposes=("prepare", "test"))

    def exercise(self, name):
        self.require(name)
        impl, good, red, error = VARIANTS[name]
        green = self.outcome(self.copy(name, "green"))
        self.assertNotIn("prepare_failed", green, green.get("prepare_failed"))
        self.assertEqual(green["tests"].status, "PASS", (green["tests"].reason, green["steps"][-1].stdout_tail))
        root = self.copy(name, "red")
        f = root / impl
        f.write_bytes(f.read_bytes().replace(good.encode(), red.encode()))
        r = self.outcome(root)["tests"]
        self.assertEqual(r.status, "FAIL", (r.reason, r.cases))
        self.assertTrue(any(c.status == "fail" for c in r.cases))
        root = self.copy(name, "error")
        f = root / impl
        if error == "rename":
            f.rename(f.with_name("moved_away.py"))
        elif error == "delete":
            f.unlink()
        else:
            f.write_bytes(f.read_bytes() + b"\n this is not valid {{{\n")
        r = self.outcome(root)["tests"]
        self.assertEqual(r.status, "ERROR", (r.reason, r.cases))

    def test_python_unittest(self):
        self.exercise("python_unittest")

    def test_python_pytest(self):
        self.exercise("python_pytest")

    def test_node_vitest(self):
        self.exercise("node_vitest")

    def test_node_jest(self):
        self.exercise("node_jest")

    def test_node_pnpm_frozen_install_and_build(self):
        if shutil.which("pnpm") is None:
            if "node" in REQUIRED:
                self.fail("pnpm required but missing")
            self.skipTest("pnpm not installed")
        root = Path(self.tmp.name)
        (root / "package.json").write_text('{"name":"factory-pnpm-fixture","scripts":{"build":"node --check app.js"}}')
        (root / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\nimporters:\n  .: {}\n")
        (root / "app.js").write_text("module.exports = 42;\n")
        project = detect_projects(root)[0]
        self.assertEqual(project.tool, "pnpm")
        result = run(project, root, LocalExecutor(), purposes=("prepare", "build"))
        self.assertEqual([step.exit_code for step in result["steps"]], [0, 0], result["steps"])

    def test_java_maven(self):
        self.exercise("java_maven")

    def test_java_gradle(self):
        self.exercise("java_gradle")

    def test_php_composer(self):
        self.exercise("php_composer")

    def test_php_wordpress_lint(self):
        if shutil.which("php") is None:
            if "php" in REQUIRED:
                self.fail("php required but missing")
            self.skipTest("php not installed")
        root = self.copy("php_wordpress", "lint")
        res = run(detect_projects(root)[0], root, LocalExecutor(), purposes=("syntax",))
        self.assertTrue(res["steps"] and all(s.exit_code == 0 for s in res["steps"]))
        (root / "broken.php").write_bytes(b"<?php function {\n")
        res = run(detect_projects(root)[0], root, LocalExecutor(), purposes=("syntax",))
        self.assertTrue(any(s.exit_code != 0 for s in res["steps"]))


if __name__ == "__main__":
    unittest.main()
