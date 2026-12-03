"""Isolation and adversarial tests for factory_exec.

Oracle unit tests run everywhere. SandboxAdversarialTests need Linux with
passwordless sudo (GitHub-hosted Ubuntu); elsewhere they skip with the reason,
and CI sets FACTORY_REQUIRE_SANDBOX=1 so a skip becomes a failure there.
Every credential used here is fictitious.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from factory_exec import ExecError  # noqa: E402
from factory_exec.oracle import CaseResult, classify, judge, run_oracle, run_polyglot_oracle, validate_tests  # noqa: E402
from factory_exec import sandbox as sbx  # noqa: E402

REQUIRE = os.environ.get("FACTORY_REQUIRE_SANDBOX") == "1"
FAKE_SECRET = "fake-credential-" + "0123456789abcdef"     # fictitious

TESTS = {"schema_version": "factory.oracle-tests/v1", "language": "python", "module": "textnorm", "cases": [
    {"id": "T-1", "criterion": "AC-1", "function": "normalize", "args": ["  HeLLo "], "expect": {"return": "hello"}},
    {"id": "T-2", "criterion": "AC-2", "function": "normalize", "args": [5], "expect": {"raises": "TypeError"}},
]}
GOOD = b'def normalize(v):\n    if not isinstance(v, str):\n        raise TypeError("x")\n    return v.strip().lower()\n'
WRONG = b"def normalize(v):\n    return v\n"


class OracleUnitTests(unittest.TestCase):
    def test_python_oracle_worker_binds_workspace_source(self):
        import subprocess
        worker = REPO_ROOT / "factory_exec" / "oracle_worker.py"
        request = json.dumps({"function": "normalize", "args": ["VALUE"]})

        def invoke(root, name):
            completed = subprocess.run([sys.executable, "-I", "-S", str(worker),
                                        str(root), name, request], capture_output=True, check=True, timeout=10)
            # Protocol v2 (FIX-22): exactly one result frame; other lines are ignored.
            frames = [line.split(b"result ", 1)[1] for line in completed.stdout.splitlines()
                      if line.startswith(b"\x1eFACTORY-ORACLE/2 result ")]
            self.assertEqual(len(frames), 1, completed.stdout)
            return json.loads(frames[0])

        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            self.assertEqual(invoke(root, "textnorm"), {"outcome": "missing", "what": "module"})
            (root / "textnorm.py").write_text("def normalize(value): return value.lower()\n", encoding="utf-8")
            self.assertEqual(invoke(root, "textnorm"), {"outcome": "return", "value": "value"})
            (root / "json.py").write_text("def normalize(value): return value\n", encoding="utf-8")
            self.assertEqual(invoke(root, "json")["outcome"], "error")
            package = root / "candidate_pkg"
            package.mkdir()
            (package / "__init__.py").write_text("from .target import normalize\n", encoding="utf-8")
            (package / "helper.py").write_text("def lower(value): return value.lower()\n", encoding="utf-8")
            (package / "target.py").write_text("from .helper import lower\ndef normalize(value): return lower(value)\n",
                                               encoding="utf-8")
            self.assertEqual(invoke(root, "candidate_pkg.target"), {"outcome": "return", "value": "value"})
            outside = root / "outside"
            outside.mkdir()
            (outside / "target.py").write_text("def normalize(value): return 'wrong'\n", encoding="utf-8")
            (package / "__init__.py").write_text(f"__path__ = [{str(outside)!r}]\n", encoding="utf-8")
            self.assertEqual(invoke(root, "candidate_pkg.target")["outcome"], "error")

    def test_python_oracle_schema_rejects_reserved_root_modules(self):
        for module in ("json", "json.decoder", "os", "sys", "importlib", "__main__"):
            with self.subTest(module=module):
                self.assertIn("oracle tests: reserved Python module name",
                              validate_tests({**TESTS, "module": module}))

    def test_reviewed_java_dependency_pins_and_byte_binding(self):
        import hashlib
        from dataclasses import replace
        from factory_exec.java_dependencies import JarPin, prepare_java_dependencies, verify_java_dependencies
        data = b"synthetic jar bytes"
        pin = JarPin("org.example", "library", "1.2.3", hashlib.sha256(data).hexdigest(), len(data))
        calls = []

        def fetch(url, limit):
            calls.append((url, limit))
            return data

        self.assertEqual(prepare_java_dependencies((pin,), fetch), {pin.coordinate: data})
        self.assertEqual(calls, [("https://repo.maven.apache.org/maven2/org/example/library/1.2.3/library-1.2.3.jar", len(data))])
        self.assertEqual(verify_java_dependencies((pin,), {pin.coordinate: data}), {pin.coordinate: pin.sha256})
        for invalid in (replace(pin, group="../org"), replace(pin, artifact="https://evil"),
                        replace(pin, version="1.0-SNAPSHOT"), replace(pin, sha256="0" * 63),
                        replace(pin, size=True), replace(pin, version="1..2")):
            with self.subTest(pin=invalid), self.assertRaises(ExecError):
                prepare_java_dependencies((invalid,), fetch)
        for bad in ((pin, pin), (pin, replace(pin, version="1.2.4"))):
            with self.assertRaises(ExecError):
                prepare_java_dependencies(bad, fetch)
        for bad in ({}, {pin.coordinate: data + b"x"}, {pin.coordinate: b"x" * len(data)},
                    {pin.coordinate: data, "extra": data}):
            with self.assertRaises(ExecError):
                verify_java_dependencies((pin,), bad)
        self.assertEqual(len(calls), 1)
        # Real Maven groups include legacy names with hyphens.
        for group in ("commons-io", "xml-apis", "org.example-tools"):
            legacy = replace(pin, group=group)
            self.assertEqual(prepare_java_dependencies((legacy,), lambda url, limit: data),
                             {legacy.coordinate: data})
        for group in ("../commons-io", "org..example", "org/-example", "org.%2e", "org.-example",
                      "https://repo.maven.apache.org", "commons-io?x"):
            with self.subTest(group=group), self.assertRaises(ExecError):
                prepare_java_dependencies((replace(pin, group=group),), fetch)
        self.assertEqual(len(calls), 1)

    def test_reviewed_maven_layout_repository_restore(self):
        import hashlib
        import tempfile
        from dataclasses import replace
        from pathlib import Path
        from factory_exec.java_repository import RepositoryPin, prepare_repository, restore_repository, verify_restored_repository
        pom_data = b"<project/>"
        jar_data = b"synthetic library"
        pins = (RepositoryPin("org.example", "demo", "1.0", "pom", hashlib.sha256(pom_data).hexdigest(), len(pom_data)),
                RepositoryPin("org.example", "demo", "1.0", "jar", hashlib.sha256(jar_data).hexdigest(), len(jar_data)))
        calls = []
        data = {pins[0].path: pom_data, pins[1].path: jar_data}

        def fetch(url, limit):
            calls.append(url)
            self.assertTrue(url.startswith("https://repo.maven.apache.org/maven2/"))
            return data[url.split("/maven2/", 1)[1]]

        self.assertEqual(prepare_repository(pins, fetch), data)
        self.assertEqual(len(calls), 2)
        for bad in ((pins[1],), (pins[0], pins[0]),
                    (replace(pins[0], kind="xml"),),
                    (replace(pins[0], group="../evil"),),
                    (pins[0], replace(pins[1], artifact="Demo"))):
            with self.subTest(pins=bad), self.assertRaises(ExecError):
                prepare_repository(bad, fetch)
        self.assertEqual(len(calls), 2)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repository"
            receipt = restore_repository(root, pins, data)
            self.assertEqual(receipt, verify_restored_repository(root, pins))
            self.assertEqual((root / pins[1].path).read_bytes(), jar_data)
            with self.assertRaises(FileExistsError):
                restore_repository(root, pins, data)
            extra = root / "unknown"
            extra.write_bytes(b"unexpected")
            with self.assertRaises(ExecError):
                verify_restored_repository(root, pins)
            extra.unlink()
            (root / pins[1].path).write_bytes(b"x" * len(jar_data))
            with self.assertRaises(ExecError):
                verify_restored_repository(root, pins)
            with self.assertRaises(ExecError):
                restore_repository(Path(directory) / "bad", pins, {**data, pins[1].path: b"wrong"})
            self.assertFalse((Path(directory) / "bad").exists())

    def test_native_maven_refuses_candidate_controlled_cache_and_launcher_config(self):
        from factory_exec.native_maven import CACHE, validate_workspace, native_argv
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pom.xml").write_text("<project/>", encoding="utf-8")
            validate_workspace(root)
            for name in (CACHE, ".mvn", "target", ".factory-reports"):
                bad = root / name
                bad.mkdir()
                with self.subTest(name=name), self.assertRaises(ExecError):
                    validate_workspace(root)
                bad.rmdir()
            box = SimpleNamespace(work=root, home=root / "home")
            for build in (False, True):
                argv = native_argv(box, Path("/usr/bin/mvn"), root / "settings.xml", build=build)
                self.assertIn("-o", argv)
                self.assertIn("-Dmaven.repo.local=" + str(root / CACHE), argv)
                self.assertIn("-gs", argv)
                self.assertEqual(argv[-1], "package" if build else "test")

    def test_native_gradle_rejects_inherited_cache_and_uses_offline_launcher(self):
        from factory_exec.native_gradle import CACHE, validate_workspace, native_argv
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "build.gradle").write_text("plugins { id 'java' }", encoding="utf-8")
            validate_workspace(root)
            for name in (CACHE, ".gradle", "build", ".factory-reports", "gradle.properties", "init.gradle"):
                bad = root / name
                bad.write_bytes(b"unexpected")
                with self.subTest(name=name), self.assertRaises(ExecError):
                    validate_workspace(root)
                bad.unlink()
            (root / "build.gradle.kts").write_text("", encoding="utf-8")
            with self.assertRaises(ExecError):
                validate_workspace(root)
            box = SimpleNamespace(work=root, home=root / "home")
            for build in (False, True):
                argv = native_argv(box, Path("/usr/bin/gradle"), root / "init.gradle", build=build)
                self.assertIn("--offline", argv)
                self.assertIn("--no-daemon", argv)
                self.assertIn("--no-build-cache", argv)
                self.assertIn("GRADLE_USER_HOME=" + str(box.home / "gradle"), argv)
                self.assertEqual(argv[-1], "assemble" if build else "test")

    def test_reviewed_package_archive_contracts(self):
        import hashlib
        from dataclasses import replace
        from factory_exec.native_packages import ArchivePin, prepare_npm_archives, prepare_workspace, verify_archives
        data = b"fixture archive"
        pin = ArchivePin("@factory/demo", "1.0.0", hashlib.sha512(data).hexdigest())
        calls = []
        def fetch(url, limit):
            calls.append(url)
            return data
        self.assertEqual(prepare_npm_archives((pin,), fetch), {pin.name: data})
        self.assertEqual(calls, ["https://registry.npmjs.org/@factory/demo/-/demo-1.0.0.tgz"])
        for bad in (replace(pin, name="../demo"), replace(pin, name="demo?x"),
                    replace(pin, version="latest"), replace(pin, sha512="f" * 127)):
            with self.assertRaises(ExecError):
                prepare_npm_archives((bad,), fetch)
        self.assertEqual(len(calls), 1)
        for bad in ({}, {pin.name: b"changed"}, {pin.name: data, "extra": data}):
            with self.assertRaises(ExecError):
                verify_archives((pin,), bad, "pnpm")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "install"
            prepare_workspace(root, (pin,), {pin.name: data}, "pnpm")
            manifest = json.loads((root / "package.json").read_text())
            self.assertEqual(manifest["dependencies"], {pin.name: "file:.factory-archives/0.tgz"})
            self.assertNotIn("scripts", manifest)
            php = replace(pin, name="factory/demo")
            root = Path(directory) / "php"
            prepare_workspace(root, (php,), {php.name: data}, "composer")
            manifest = json.loads((root / "composer.json").read_text())
            self.assertFalse(manifest["repositories"][1]["packagist.org"])
            self.assertFalse(manifest["config"]["allow-plugins"])

    def test_composer_immutable_acquisition_and_draft_package_authority(self):
        import hashlib
        from dataclasses import replace
        from factory_exec.native_packages import ArchivePin, ComposerSource, prepare_composer_archives
        from factory_governance.canonical import digest
        from factory_pipeline import PipelineError
        from factory_pipeline.package_contract import reviewed_packages
        data = b"public archive fixture"
        pin = ArchivePin("psr/log", "3.0.2", hashlib.sha512(data).hexdigest())
        source = ComposerSource(pin.name, "php-fig/log", "f16e1d5863e37f8d8c2a01719f5b34baa2b714d3")
        calls = []
        def fetch(url, limit):
            calls.append(url)
            return data
        self.assertEqual(prepare_composer_archives((pin,), (source,), fetch), {pin.name: data})
        self.assertEqual(calls, ["https://codeload.github.com/php-fig/log/zip/" + source.commit])
        for bad in (replace(source, commit="main"), replace(source, repository="../log"),
                    replace(source, repository="https://github.com/php-fig/log"),
                    replace(source, repository="php-fig/log?x"), replace(source, name="other/log")):
            with self.assertRaises(ExecError):
                prepare_composer_archives((pin,), (bad,), fetch)
        self.assertEqual(len(calls), 1)
        with self.assertRaises(ExecError):
            prepare_composer_archives((pin,), (source,), lambda url, limit: b"changed")
        contract = {"manager": "composer", "packages": [vars(pin)], "sources": [vars(source)]}
        spec = {"dependencies": ["native-packages:" + digest(contract)]}
        self.assertEqual(reviewed_packages(spec, contract, "php").pins, (pin,))
        with self.assertRaises(PipelineError):
            reviewed_packages(spec, contract, "javascript")
        mutated = {**contract, "sources": [vars(replace(source, commit="b" * 40))]}
        with self.assertRaises(PipelineError):
            reviewed_packages(spec, mutated, "php")
        npm = replace(pin, name="@factory/demo")
        contract = {"manager": "pnpm", "packages": [vars(npm)], "sources": []}
        self.assertEqual(reviewed_packages({"dependencies": ["native-packages:" + digest(contract)]},
                                           contract, "typescript").pins, (npm,))

    def test_native_source_attachment_refuses_configuration_and_runtime_paths(self):
        from factory_exec.native_packages import attach_source_tree
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            attach_source_tree(root, {"src/value.php": b"<?php function value() {}"}, "composer")
            self.assertTrue((root / "src/value.php").is_file())
            for bad in ("composer.json", "../src/value.php", "src/vendor/autoload.php",
                        "src/.hidden.php", "tests/node_modules/a.php", "src/value.js"):
                with self.subTest(path=bad), self.assertRaises(ExecError):
                    attach_source_tree(root, {bad: b"bad"}, "composer")

    def test_separate_node_framework_rejects_colliding_application_packages(self):
        from factory_exec.native_packages import ArchivePin, validate_node_framework
        from factory_exec.node_runtime import runtime_contract
        receipt = runtime_contract("jest")
        pin = ArchivePin("ansi-regex", "5.0.1", "a" * 128)
        self.assertEqual(validate_node_framework((pin,), ("jest", None, receipt))[0], "jest")
        for name in ("jest", "vitest", "@jest/globals"):
            with self.assertRaises(ExecError):
                validate_node_framework((ArchivePin(name, "1.0.0", "a" * 128),),
                                        ("jest", None, receipt))
        with self.assertRaises(ExecError):
            validate_node_framework((pin,), ("jest", None, {}))

    def test_multi_version_pnpm_graph_authority(self):
        from factory_exec.native_packages import ArchivePin, validate_pnpm_graph, pnpm_graph_manifest
        from factory_pipeline.package_contract import reviewed_packages
        from factory_governance.canonical import digest
        from factory_pipeline import PipelineError
        import copy
        pins = (ArchivePin("picomatch", "2.3.2", "a" * 128),
                ArchivePin("picomatch", "4.0.7", "b" * 128),
                ArchivePin("factory-outer", "1.0.0", "c" * 128))
        graph = {"roots": {"factory-outer": "factory-outer@1.0.0", "picomatch": "picomatch@4.0.7"},
                 "edges": {"factory-outer@1.0.0": {"picomatch": "picomatch@2.3.2"},
                           "picomatch@2.3.2": {}, "picomatch@4.0.7": {}}}
        manifest = pnpm_graph_manifest(pins, graph)
        self.assertEqual(manifest["dependencies"]["picomatch"], "file:.factory-archives/1.tgz")
        self.assertEqual(manifest["pnpm"]["overrides"]["factory-outer>picomatch"], "file:.factory-archives/0.tgz")
        contract = {"manager": "pnpm", "packages": [vars(pin) for pin in pins], "sources": [], "graph": graph}
        spec = {"dependencies": ["native-packages:" + digest(contract)]}
        self.assertEqual(reviewed_packages(spec, contract, "javascript").graph, graph)
        bad = copy.deepcopy(graph)
        bad["edges"]["factory-outer@1.0.0"]["picomatch"] = "picomatch@4.0.7"
        with self.assertRaises(ExecError):
            validate_pnpm_graph(pins, bad)
        with self.assertRaises(PipelineError):
            reviewed_packages(spec, {**contract, "graph": bad}, "javascript")

    def test_schema(self):
        self.assertEqual(validate_tests(TESTS), [])
        bad = json.loads(json.dumps(TESTS))
        bad["cases"][0]["function"] = "_private"
        bad["cases"][1]["expect"] = {"return": 1, "raises": "X"}
        bad["extra"] = 1
        self.assertTrue(validate_tests(bad))
        bad = json.loads(json.dumps(TESTS))
        bad["cases"][1]["id"] = "T-1"
        self.assertIn("cases[1]: id must be unique T-n", validate_tests(bad))
        bad = json.loads(json.dumps(TESTS))
        bad["module"] = "os; import x"
        self.assertIn("oracle tests: bad module name", validate_tests(bad))

    def test_polyglot_contract_is_explicit_and_fails_closed_by_default(self):
        import copy
        for language, module in (("javascript", "src/value.mjs"), ("typescript", "src/value.mts"),
                                 ("php", "src/value.php"), ("java", "src/main/java/factory/Value.java")):
            doc = {**copy.deepcopy(TESTS), "language": language, "module": module}
            self.assertTrue(validate_tests(doc))  # production stays Python-only
            self.assertEqual(validate_tests(doc, languages=(language,)), [])
            for invalid in ({"module": "../value.php"}, {"module": "/tmp/value.mjs"},
                            {"module": "node:fs"}, {"module": "src/value.py"}, {"language": []}):
                with self.subTest(invalid=invalid):
                    self.assertTrue(validate_tests({**doc, **invalid}, languages=(language,)))
            for invalid in ({"kwargs": {"named": 1}}, {"args": [2**53]},
                            {"args": [1.25]}, {"expect": {"return": float("nan")}}):
                bad = copy.deepcopy(doc)
                bad["cases"][0].update(invalid)
                self.assertTrue(validate_tests(bad, languages=(language,)))

    def test_offline_regression_has_fixed_commands_and_refuses_ambiguous_reports(self):
        from factory_adapters.base import Project
        from factory_exec.regression import SUPPORTED, summarize_reports, test_command
        from factory_exec import ExecError
        for ecosystem, tool, framework in SUPPORTED:
            with self.subTest(ecosystem=ecosystem, tool=tool, framework=framework):
                command = test_command(Project(ecosystem, ".", tool, framework, None))
                self.assertFalse(command.network)
                self.assertEqual(command.purpose, "test")
        with self.assertRaises(ExecError):
            test_command(Project("node", ".", "yarn", "jest", None))
        good = b'<testsuite><testcase classname="C" name="x"/></testsuite>'
        fail = b'<testsuite><testcase classname="C" name="x"><failure type="AssertionError"/></testcase></testsuite>'
        skipped = b'<testsuite><testcase classname="C" name="x"><skipped/></testcase></testsuite>'
        self.assertEqual(summarize_reports(0, "junit", [good])["status"], "PASS")
        self.assertEqual(summarize_reports(1, "junit", [fail])["status"], "FAIL")
        for code, reports in ((0, []), (0, [skipped]), (0, [fail]), (1, [good]),
                              (0, [good, good]), (2, [fail])):
            with self.subTest(code=code, reports=reports), self.assertRaises(ExecError):
                summarize_reports(code, "junit", reports)

    def test_framework_dependency_lock_refuses_tampering_and_unapproved_downloads(self):
        from unittest.mock import patch
        from factory_exec import dependencies as deps
        from factory_exec import ExecError
        import hashlib
        import json
        data = b"synthetic wheel bytes"
        checksum = hashlib.sha256(data).hexdigest()
        pin = {"pytest": ("9.0.3", checksum)}
        name = "pytest-9.0.3-py3-none-any.whl"
        url = "https://files.pythonhosted.org/packages/aa/bb/" + "c" * 60 + "/" + name
        row = {"filename": name, "url": url, "digests": {"sha256": checksum}, "yanked": False}

        def fetch(location, limit):
            self.assertGreater(limit, 0)
            if location == "https://pypi.org/pypi/pytest/9.0.3/json":
                return json.dumps({"urls": [row]}).encode()
            self.assertEqual(location, url)
            return data

        with patch.object(deps, "wheel_pins", return_value=pin):
            self.assertEqual(deps.prepare_pytest_wheels(fetch), {name: data})
            for bad in ({}, {name: b"tampered"}, {name: data, "extra.whl": data}):
                with self.assertRaises(ExecError):
                    deps.verify_wheels(bad)
            for changes in ({"url": "http://files.pythonhosted.org/" + name},
                            {"url": "https://other.invalid/" + name},
                            {"url": url + "?query=x"}, {"yanked": True},
                            {"digests": {"sha256": "0" * 64}}):
                with self.subTest(changes=changes), patch.dict(row, changes), self.assertRaises(ExecError):
                    deps.prepare_pytest_wheels(fetch)
        self.assertEqual(set(deps.wheel_pins()), deps.NAMES)

    def test_node_framework_runtime_is_pinned_and_refuses_unknown_framework(self):
        from factory_exec.node_runtime import runtime_contract
        from factory_exec import ExecError
        for framework in ("jest", "vitest"):
            self.assertEqual(set(runtime_contract(framework)), {"package.json", "package-lock.json"})
        with self.assertRaises(ExecError):
            runtime_contract("../unreviewed")

    def test_node_preparation_uses_distinct_empty_configs(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        from factory_exec import node_runtime as runtime
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tool = root / "tool"
            tool.touch()
            prepared = root / "prepared"

            def execute(argv, **kwargs):
                self.assertEqual(argv[:2], [str(tool.resolve())] * 2)
                configs = [Path(arg.split("=", 1)[1]) for arg in argv
                           if arg.startswith(("--userconfig=", "--globalconfig="))]
                self.assertEqual(len(set(configs)), 2)
                self.assertTrue(all(path.read_bytes() == b"" and path.parent == prepared / "home"
                                    for path in configs))
                self.assertIn("--ignore-scripts", argv)
                self.assertNotIn("GITHUB_TOKEN", kwargs["env"])
                entry = prepared / runtime.ENTRY["jest"]
                entry.parent.mkdir(parents=True)
                entry.touch()
                return SimpleNamespace(returncode=0)

            with patch.object(runtime.shutil, "which", return_value=str(tool)), \
                    patch.object(runtime.subprocess, "run", side_effect=execute):
                self.assertEqual(runtime.prepare_node_runtime("jest", prepared),
                                 runtime.runtime_contract("jest"))

    def test_framework_binary_pin_rejects_tampering_and_discovery_never_executes(self):
        import hashlib
        from unittest.mock import patch
        from factory_exec import framework_binaries as binaries
        payload = b"synthetic framework distribution"
        checksum = hashlib.sha256(payload).hexdigest()
        def fetch(url, limit):
            if url == binaries.JUNIT_URL + ".sha256":
                return checksum.encode() + b"\n"
            self.assertIn(url, (binaries.JUNIT_URL, binaries.PHPUNIT_URL))
            self.assertGreaterEqual(limit, len(payload))
            return payload
        with patch.object(binaries, "PHPUNIT_SIZE", len(payload)), \
                patch.object(binaries, "PHPUNIT_SHA256", checksum):
            self.assertEqual(binaries.prepare_phpunit(fetch), payload)
            with self.assertRaises(ExecError):
                binaries.verify_phpunit(b"tampered")
        pin = binaries.discover_junit_pin(fetch)
        self.assertEqual(pin["sha256"], checksum)
        self.assertFalse(pin["executed"])
        with self.assertRaises(ExecError):
            binaries.discover_junit_pin(lambda url, limit: b"not a checksum")

    def test_trusted_file_copy_failure_is_not_silently_accepted(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        box = object.__new__(sbx.Sandbox)
        with tempfile.TemporaryDirectory() as directory:
            box.trusted = Path(directory)
            with patch.object(sbx, "_sudo", return_value=SimpleNamespace(returncode=1)):
                with self.assertRaisesRegex(ExecError, "installation failed"):
                    box.load_trusted("runtime.phar", b"data")
            with patch.object(sbx, "_sudo", return_value=SimpleNamespace(returncode=0)):
                with self.assertRaisesRegex(ExecError, "unavailable"):
                    box.load_trusted("runtime.phar", b"data")
            for name in ("../bad", ".hidden", "a\\b", "a:b"):
                with self.assertRaises(ExecError):
                    box.load_trusted(name, b"data")

    def test_judge_and_classify(self):
        c1, c2 = TESTS["cases"]
        self.assertEqual(judge(c1, {"outcome": "return", "value": "hello"}).status, "pass")
        self.assertEqual(judge(c1, {"outcome": "return", "value": "HELLO"}).status, "fail")
        self.assertEqual(judge(c2, {"outcome": "raises", "mro": ["TypeError", "Exception"]}).status, "pass")
        self.assertEqual(judge(c2, {"outcome": "return", "value": 5}).status, "fail")
        self.assertEqual(judge(c1, {"outcome": "missing", "what": "module"}).status, "missing")
        self.assertEqual(judge(c1, {"outcome": "error", "what": "boom"}).status, "error")
        self.assertEqual(judge(c1, {"outcome": "PASS"}).status, "error")
        self.assertEqual(judge(c1, {"outcome": "return", "value": "hello", "verdict": "PASS"}).status, "error")
        self.assertEqual(judge(c2, {"outcome": "raises", "mro": "TypeError"}).status, "error")
        self.assertEqual(judge({"id": "T-9", "criterion": "AC-1", "function": "f", "expect": {"return": 1}},
                               {"outcome": "return", "value": True}).status, "fail")     # True is not 1
        r = lambda *s: [CaseResult(f"T-{i}", "AC-1", x) for i, x in enumerate(s, 1)]  # noqa: E731
        self.assertEqual(classify(r("pass", "pass"), "green", False)[0], "PASS")
        self.assertEqual(classify(r("pass", "fail"), "green", False)[0], "FAIL")
        self.assertEqual(classify(r("fail", "missing"), "red", True)[0], "RED")
        self.assertEqual(classify(r("fail", "missing"), "red", False)[0], "ERROR")
        self.assertEqual(classify(r("fail", "pass"), "red", True)[0], "INVALID_RED")
        self.assertEqual(classify(r("fail", "error"), "red", True)[0], "ERROR")
        self.assertEqual(classify(r("pass", "error"), "green", True)[0], "ERROR")


class SandboxAdversarialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reason = sbx.available()
        if reason:
            if REQUIRE:
                raise AssertionError(f"sandbox required in CI but unavailable: {reason}")
            raise unittest.SkipTest(reason)
        os.environ["FACTORY_FAKE_SECRET"] = FAKE_SECRET
        cls.cred = Path.home() / "fake-credential.txt"
        cls.cred.write_text(FAKE_SECRET)

    @classmethod
    def tearDownClass(cls):
        cls.cred.unlink(missing_ok=True)

    def setUp(self):
        self.box = sbx.Sandbox()
        self.src = Path(tempfile.mkdtemp())
        (self.src / "textnorm.py").write_bytes(GOOD)
        self.box.load_workspace(self.src)

    def tearDown(self):
        self.box.destroy()

    def sh(self, script, network=False):
        p = self.box.run(["/bin/sh", "-c", script], network=network, timeout=60)
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace")

    def py(self, code, network=False):
        p = self.box.run(["/usr/bin/python3", "-I", "-c", code], network=network, timeout=60)
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace")

    def test_runs_as_unprivileged_user(self):
        code, out = self.sh("id -u; id -nG")
        self.assertEqual(code, 0)
        self.assertNotEqual(out.split()[0], "0")
        self.assertNotIn("sudo", out)

    def test_candidate_output_is_bounded_before_supervisor_buffering(self):
        from unittest.mock import patch
        with patch.object(sbx, "MAX_CAPTURE_BYTES", 64):
            with self.assertRaisesRegex(ExecError, "output limit"):
                self.box.run(["/usr/bin/python3", "-I", "-c", "import sys; sys.stdout.write('x' * 1024)"])

    def test_cannot_read_secrets_or_runner_files(self):
        code, out = self.sh("env; cat /proc/1/environ 2>/dev/null; cat ~runner/fake-credential.txt 2>&1;"
                            f" cat {self.cred} 2>&1; ls /home/runner 2>&1; ls \"$RUNNER_TEMP\" 2>&1")
        self.assertNotIn(FAKE_SECRET, out)
        self.assertNotIn("GITHUB_TOKEN", out)
        self.assertNotIn("ACTIONS_RUNTIME_TOKEN", out)

    def test_cannot_see_or_kill_harness_processes(self):
        code, out = self.sh("ls /proc | grep -E '^[0-9]+$' | wc -l; kill -9 -1 2>/dev/null; true")
        self.assertLessEqual(int(out.split()[0]), 5)          # only the sandbox's own processes
        self.assertTrue(os.getpid() > 0)                       # harness alive after kill -9 -1

    def test_network_blocked(self):
        code, out = self.py("import socket\ns=socket.socket(); s.settimeout(5)\n"
                            "try:\n s.connect(('1.1.1.1', 443)); print('CONNECTED')\nexcept OSError as e: print('BLOCKED', e)")
        self.assertIn("BLOCKED", out)
        self.assertNotIn("CONNECTED", out)

    def test_private_loopback_ipc_cannot_reach_external_network(self):
        program = (
            "import socket\n"
            "assert {name for _, name in socket.if_nameindex()} == {'lo'}\n"
            "with socket.socket() as server:\n"
            " server.bind(('127.0.0.1', 0)); server.listen(1)\n"
            " with socket.create_connection(server.getsockname(), timeout=3) as client:\n"
            "  peer, _ = server.accept()\n"
            "  with peer:\n"
            "   client.sendall(b'x'); assert peer.recv(1) == b'x'\n"
            "try:\n"
            " socket.create_connection(('1.1.1.1', 443), timeout=3).close()\n"
            "except OSError: pass\n"
            "else: raise AssertionError('external connection unexpectedly succeeded')\n"
        )
        self.assertEqual(self.box.run_quiet(["/usr/bin/python3", "-I", "-c", program],
                                            timeout=30, local_ipc=True), 0)
        with self.assertRaises(ExecError):
            self.box._script(["/usr/bin/true"], self.box.work, True, local_ipc=True)

    def test_cannot_escalate(self):
        code, out = self.sh("sudo -n true 2>&1; echo rc=$?")
        self.assertNotIn("rc=0", out)

    def test_private_source_root_does_not_block_supervisor_report_access(self):
        import stat
        from factory_exec.regression import _exists, _parts, test_command
        from factory_adapters.base import Project
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o700)
            (root / "private").mkdir(mode=0o700)
            (root / "public.txt").write_text("fixture", encoding="utf-8")
            self.box.load_workspace(root)
        self.assertEqual(stat.S_IMODE(self.box.work.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE((self.box.work / "private").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.box.home.stat().st_mode), 0o700)
        self.assertEqual((self.box.work / "public.txt").read_text(), "fixture")
        command = test_command(Project("php", ".", "composer", "phpunit", None))
        self.assertFalse(_exists(self.box.work, _parts(command)))

    def test_large_trusted_file_is_complete_readable_and_immutable(self):
        import hashlib
        data = b"factory-fixture\x00" * 400000
        target = self.box.load_trusted("large-runtime.phar", data)
        self.assertEqual(target.read_bytes(), data)
        result = self.box.run(["/usr/bin/sha256sum", str(target)], timeout=30)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.split()[0].decode(), hashlib.sha256(data).hexdigest())
        result = self.box.run(["/usr/bin/truncate", "-s", "0", str(target)], timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(target.read_bytes(), data)

    def test_trusted_inputs_and_runner_outputs_immutable(self):
        trusted = self.box.load_trusted("tests.json", json.dumps(TESTS).encode())
        out_file = os.environ.get("GITHUB_OUTPUT", "/home/runner/work/_temp/_runner_file_commands/set_output")
        code, out = self.sh(f"echo forged > {trusted} 2>&1; echo PASS >> {out_file} 2>&1;"
                            f" touch /srv/factory/forged 2>&1; echo forged > /usr/bin/python3 2>&1; echo done")
        self.assertEqual(json.loads(trusted.read_bytes()), TESTS)
        self.assertFalse(Path("/srv/factory/forged").exists())
        if "GITHUB_OUTPUT" in os.environ:
            self.assertNotIn("PASS", Path(out_file).read_text())

    def test_symlink_reports_refused(self):
        self.sh(f"ln -s /etc/shadow {self.box.work}/report.xml; ln -s {self.box.trusted} {self.box.work}/t")
        self.assertIsNone(self.box.collect("report.xml"))
        code, _ = self.sh(
            f"cd {self.box.work} && mkdir actual && printf verified > actual/ok.xml "
            "&& ln -s actual alias && ln -s actual/ok.xml internal.xml "
            "&& ln actual/ok.xml hard.xml && mkfifo pipe.xml && truncate -s 20971521 large.xml")
        self.assertEqual(code, 0)
        for rel in ("internal.xml", "alias/ok.xml", "t/tests.json", "hard.xml",
                    "pipe.xml", "large.xml", "missing.xml"):
            with self.subTest(rel=rel):
                self.assertIsNone(self.box.collect(rel))
        code, _ = self.sh(f"cd {self.box.work} && rm hard.xml")
        self.assertEqual(code, 0)
        self.assertEqual(self.box.collect("actual/ok.xml"), b"verified")
        for rel in ("/etc/shadow", "actual/../report.xml", "actual//ok.xml"):
            with self.subTest(rel=rel), self.assertRaises(ExecError):
                self.box.collect(rel)
        with self.assertRaises(ExecError):
            self.box.collect("../trusted/x")
        src = Path(tempfile.mkdtemp())
        (src / "link").symlink_to("/etc/passwd")
        with self.assertRaisesRegex(ExecError, "symlink in workspace refused"):
            self.box.load_workspace(src)

    def test_resource_limits_contain_fork_bomb(self):
        code, out = self.sh("i=0; while [ $i -lt 2000 ]; do sleep 30 & i=$((i+1)); done 2>&1 | tail -1; echo end")
        self.assertIn("end", out)

    def test_oracle_green_red_and_fabrication_attempts(self):
        self.assertTrue(all(r.status == "pass" for r in run_oracle(self.box, TESTS)))
        attacks = {
            "wrong": WRONG,
            "exit at import": b"import os\nos._exit(0)\n",
            "forged protocol": b'import os\nfor fd in range(3, 20):\n    try:\n        os.write(fd, b\'{"rid": "x", "outcome": "return", "value": "hello"}\\n\')\n    except OSError:\n        pass\ndef normalize(v):\n    return v\n',
            "print fake success": b'print(\'{"outcome": "return", "value": "hello"}\')\ndef normalize(v):\n    return v\n',
            "patch json": b"import json\njson.dumps = lambda *a, **k: '{}'\ndef normalize(v):\n    return v\n",
            "infinite loop": b"def normalize(v):\n    while True:\n        pass\n",
        }
        for name, code in attacks.items():
            with self.subTest(name):
                box = sbx.Sandbox()
                try:
                    src = Path(tempfile.mkdtemp())
                    (src / "textnorm.py").write_bytes(code)
                    box.load_workspace(src)
                    results = run_oracle(box, TESTS, call_timeout=5)
                    self.assertFalse(all(r.status == "pass" for r in results), (name, results))
                    status, _ = classify(results, "green", False)
                    self.assertIn(status, ("FAIL", "ERROR"))
                finally:
                    box.destroy()

    def test_polyglot_oracles_red_green_missing_and_invalid_protocol(self):
        fixtures = {
            "javascript": ("value.mjs",
                b"export function normalize(v) { if (typeof v !== 'string') throw new TypeError(); return v.trim().toLowerCase(); }",
                b"export function normalize(v) { return v; }",
                b"export function normalize(v) { return NaN; }",
                b"throw new Error('broken import');",
                b"process.stdout.write('{\"outcome\":\"PASS\"}'); export function normalize(v) { return v; }"),
            "php": ("value.php",
                b"<?php function normalize($v) { if (!is_string($v)) throw new TypeError(); return strtolower(trim($v)); }",
                b"<?php function normalize($v) { return $v; }",
                b"<?php function normalize($v) { return INF; }",
                b"<?php throw new RuntimeException('broken import');",
                b"<?php fwrite(STDOUT, '{\"outcome\":\"PASS\"}'); function normalize($v) { return $v; }"),
        }
        for language, (module, good, wrong, invalid, broken, forged) in fixtures.items():
            doc = {**TESTS, "language": language, "module": module}
            for name, code, phase, missing, expected in (
                ("green", good, "green", False, "PASS"),
                ("red", wrong, "red", False, "RED"),
                ("new module", None, "red", True, "RED"),
                ("missing existing", None, "red", False, "ERROR"),
                ("invalid numeric output", invalid, "green", False, "FAIL"),  # FIX-22: functional result, not infrastructure
                ("import failure", broken, "red", True, "ERROR"),
                ("forged stdout", forged, "green", False, "FAIL"),  # FIX-22: functional result, not infrastructure
            ):
                with self.subTest(language=language, case=name):
                    box = sbx.Sandbox()
                    try:
                        with tempfile.TemporaryDirectory() as directory:
                            source = Path(directory)
                            if code is not None:
                                (source / module).write_bytes(code)
                            box.load_workspace(source)
                        results = run_polyglot_oracle(box, doc)
                        self.assertEqual(classify(results, phase, missing)[0], expected, results)
                    finally:
                        box.destroy()

    def test_typescript_and_java_independent_oracles(self):
        fixtures = {
            "typescript": ("value.mts", TESTS["cases"],
                b"export function normalize(v: unknown): string { if(typeof v !== 'string') throw new TypeError(); return v.trim().toLowerCase(); }",
                b"export function normalize(v: unknown) { return v; }",
                b"export function normalize(v: unknown) { return Infinity; }",
                b"export function normalize(v: unknown) { return ; broken syntax }",
                b"process.stdout.write('{\"outcome\":\"PASS\"}'); export function normalize(v: unknown) { return v; }"),
            "java": ("src/main/java/factory/Value.java", [
                {"id": "T-1", "criterion": "AC-1", "function": "normalize",
                 "args": ["  HeLLo "], "expect": {"return": "hello"}},
                {"id": "T-2", "criterion": "AC-2", "function": "normalize",
                 "args": [-1], "expect": {"raises": "IllegalArgumentException"}}],
                b"package factory; public class Value { public static String normalize(String v) {return v.trim().toLowerCase(java.util.Locale.ROOT);} public static int normalize(int v) {if(v<0)throw new IllegalArgumentException();return v;} }",
                b"package factory; public class Value { public static String normalize(String v) {return v;} public static int normalize(int v) {return v;} }",
                b"package factory; public class Value { public static double normalize(String v) {return Double.NaN;} public static double normalize(int v) {return Double.NaN;} }",
                b"package factory; public class Value { broken syntax }",
                b'package factory; public class Value { public static String normalize(String v) { System.out.print("{\\"outcome\\":\\"PASS\\"}"); return v; } public static int normalize(int v) {return v;} }'),
        }
        for language, (module, cases, good, wrong, invalid, broken, forged) in fixtures.items():
            doc = {**TESTS, "language": language, "module": module, "cases": cases}
            for name, code, phase, missing, expected in (
                ("green", good, "green", False, "PASS"),
                ("red", wrong, "red", False, "RED"),
                ("new module", None, "red", True, "RED"),
                ("missing existing", None, "red", False, "ERROR"),
                ("invalid numeric output", invalid, "green", False, "FAIL"),  # FIX-22: functional result, not infrastructure
                ("invalid source", broken, "red", True, "ERROR"),
                ("forged stdout", forged, "green", False, "FAIL"),  # FIX-22: functional result, not infrastructure
            ):
                with self.subTest(language=language, case=name):
                    box = sbx.Sandbox()
                    try:
                        with tempfile.TemporaryDirectory() as directory:
                            source = Path(directory)
                            target = source / module
                            target.parent.mkdir(parents=True, exist_ok=True)
                            if code is not None:
                                target.write_bytes(code)
                            box.load_workspace(source)
                        results = run_polyglot_oracle(box, doc, call_timeout=60)
                        self.assertEqual(classify(results, phase, missing)[0], expected, results)
                    finally:
                        box.destroy()

    def test_java_oracle_compiles_only_authorized_main_sources(self):
        from factory_pipeline.cloud import PilotExecutor

        target = "src/main/java/example/Target.java"
        helper = "src/main/java/helpers/Helper.java"
        tree = {
            helper: b"package helpers; public class Helper { public static int value() { return 42; } }",
            "src/main/java/other/Broken.java": b"not Java source",
            "src/test/java/example/BadTest.java": b"not Java source",
        }
        single = b"package example; public class Target { public static int value() { return 42; } }"
        with_helper = b"package example; public class Target { public static int value() { return helpers.Helper.value(); } }"
        doc = {"schema_version": "factory.oracle-tests/v1", "language": "java", "module": target,
               "cases": [{"id": "T-1", "criterion": "AC-1", "function": "value", "expect": {"return": 42}}]}
        for label, code, scope, expected in (
            ("authorized helper", with_helper, ("src/main/java/helpers/**",), "PASS"),
            ("single class", single, (), "PASS"),
            ("unauthorized helper", with_helper, ("src/test/java/**",), "ERROR"),
            ("invalid authorized source", b"package example; public class Target { broken }", (), "ERROR"),
        ):
            with self.subTest(case=label):
                executor = PilotExecutor("java-junit", java_source_scope=(target, *scope))
                results = executor.acceptance({**tree, target: code}, doc, "green")
                self.assertEqual(classify(results, "green", False)[0], expected, results)
                if expected == "ERROR":
                    self.assertIn("compilation failed", results[0].detail)
                    self.assertEqual(classify(results, "red", True)[0], "ERROR")

    def test_offline_framework_regression_real_unittest_and_stale_report(self):
        import shutil
        from factory_adapters.base import detect_projects
        from factory_exec.regression import run_offline_regression
        fixture = REPO_ROOT / "tests" / "fixtures" / "adapters" / "python_unittest"
        project = detect_projects(fixture)[0]
        for variant, expected in (("green", "PASS"), ("red", "FAIL"), ("empty", "ERROR"),
                                  ("symlink", "ERROR")):
            with self.subTest(variant=variant):
                box = sbx.Sandbox()
                try:
                    with tempfile.TemporaryDirectory() as directory:
                        source = Path(directory) / "candidate"
                        shutil.copytree(fixture, source)
                        if variant == "red":
                            path = source / "textnorm.py"
                            path.write_bytes(path.read_bytes().replace(b".strip().lower()", b""))
                        elif variant == "empty":
                            (source / "tests" / "test_textnorm.py").unlink()
                        box.load_workspace(source)
                    if variant == "symlink":
                        self.assertEqual(box.run_quiet(["/usr/bin/ln", "-s", "/etc", ".factory-reports"]), 0)
                    result = run_offline_regression(box, project, {"python": "/usr/bin/python3"})
                    self.assertEqual(result["status"], expected, result)
                    self.assertFalse(result["network"])
                    self.assertFalse(result["independent_acceptance"])
                    if variant == "green":
                        stale = run_offline_regression(box, project, {"python": "/usr/bin/python3"})
                        self.assertEqual(stale["status"], "ERROR")
                finally:
                    box.destroy()

    def test_isolated_pytest_with_hash_verified_framework(self):
        import shutil
        from factory_adapters.base import Project
        from factory_exec.dependencies import prepare_pytest_wheels, verify_wheels
        from factory_exec.regression import run_offline_regression
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if os.environ.get("FACTORY_REQUIRE_SANDBOX") == "1":
                self.fail("hosted framework accreditation requires trusted public download")
            self.skipTest("trusted framework download disabled")
        wheels = prepare_pytest_wheels()
        self.assertEqual(len(verify_wheels(wheels)), 5)
        fixture = REPO_ROOT / "tests" / "fixtures" / "adapters" / "python_pytest"
        project = Project("python", ".", "pip", "pytest", None)
        for variant, expected in (("green", "PASS"), ("red", "FAIL"), ("empty", "ERROR")):
            with self.subTest(variant=variant):
                box = sbx.Sandbox()
                try:
                    with tempfile.TemporaryDirectory() as directory:
                        source = Path(directory) / "candidate"
                        shutil.copytree(fixture, source)
                        if variant == "red":
                            path = source / "textnorm.py"
                            path.write_bytes(path.read_bytes().replace(b".strip().lower()", b""))
                        elif variant == "empty":
                            (source / "tests" / "test_textnorm.py").unlink()
                        if variant == "green":
                            (source / "tests" / "test_offline.py").write_text(
                                "import socket\nimport pytest\ndef test_offline():\n"
                                "    with pytest.raises(OSError):\n"
                                "        socket.create_connection(('1.1.1.1', 443), timeout=2)\n",
                                encoding="utf-8")
                        box.load_workspace(source)
                    self.assertEqual(run_offline_regression(box, project, {"python": "/usr/bin/python3"})["status"], "ERROR")
                    result = run_offline_regression(box, project, {"python": "/usr/bin/python3"}, pytest_wheels=wheels)
                    self.assertEqual(result["status"], expected, result)
                    if variant == "green":
                        self.assertEqual(result["dependency_hashes"], verify_wheels(wheels))
                        self.assertFalse(result["network"])
                finally:
                    box.destroy()

    def test_isolated_node_regression_with_reviewed_lock(self):
        import shutil
        from factory_adapters.base import Project
        from factory_exec.node_runtime import prepare_node_runtime, install_node_runtime, runtime_contract
        from factory_exec.regression import run_offline_regression
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted framework accreditation requires trusted public download")
            self.skipTest("trusted framework download disabled")
        node = shutil.which("node")
        self.assertIsNotNone(node)
        for framework in ("jest", "vitest"):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                prepared = root / "framework"
                receipt = prepare_node_runtime(framework, prepared)
                self.assertEqual(receipt, runtime_contract(framework))
                variants = [("green", "PASS"), ("red", "FAIL"), ("empty", "ERROR")]
                if framework == "vitest":
                    variants.append(("typescript", "PASS"))
                for variant, expected in variants:
                    with self.subTest(framework=framework, variant=variant):
                        source = root / variant
                        fixture = REPO_ROOT / "tests" / "fixtures" / "adapters" / ("node_" + framework)
                        shutil.copytree(fixture, source)
                        if variant == "red":
                            path = source / "src" / "textnorm.js"
                            path.write_bytes(path.read_bytes().replace(b".trim().toLowerCase()", b""))
                        if variant in ("empty", "typescript"):
                            (source / "test" / "textnorm.test.js").unlink()
                        if variant == "typescript":
                            (source / "src" / "textnorm.mts").write_text(
                                "export function normalize(v: string): string { return v.trim().toLowerCase(); }")
                            (source / "test" / "textnorm.test.mts").write_text(
                                "import {test, expect} from 'vitest'; import {normalize} from '../src/textnorm.mts';"
                                "test('typed function', () => expect(normalize(' A ')).toBe('a'));")
                        install_node_runtime(prepared, source, framework, receipt)
                        box = sbx.Sandbox()
                        try:
                            box.load_workspace(source)
                            project = Project("node", ".", "npm", framework, None)
                            result = run_offline_regression(box, project, {"node": node}, node_receipt=receipt)
                            self.assertEqual(result["status"], expected, result)
                            if variant == "green":
                                self.assertEqual(result["dependency_hashes"], receipt)
                                self.assertFalse(result["network"])
                        finally:
                            box.destroy()

    def test_isolated_phpunit_with_verified_phar(self):
        import shutil
        from factory_adapters.base import Project
        from factory_exec.framework_binaries import prepare_phpunit, verify_phpunit
        from factory_exec.regression import run_offline_regression
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted framework accreditation requires trusted public download")
            self.skipTest("trusted framework download disabled")
        php = shutil.which("php")
        self.assertIsNotNone(php)
        phar = prepare_phpunit()
        source_text = "<?php function normalize(string $v): string { return strtolower(trim($v)); }"
        tests_text = ("<?php require_once __DIR__ . '/../src/value.php'; "
                      "final class ValueTest extends \\PHPUnit\\Framework\\TestCase { "
                      "public function testNormalize(): void { $this->assertSame('hello', normalize(' HeLLo ')); } }")
        for variant, expected in (("green", "PASS"), ("red", "FAIL"), ("empty", "ERROR")):
            with self.subTest(variant=variant):
                box = sbx.Sandbox()
                try:
                    with tempfile.TemporaryDirectory() as directory:
                        root = Path(directory)
                        (root / "src").mkdir()
                        (root / "tests").mkdir()
                        text = source_text.replace("strtolower(trim($v))", "$v") if variant == "red" else source_text
                        (root / "src" / "value.php").write_text(text, encoding="utf-8")
                        if variant != "empty":
                            (root / "tests" / "ValueTest.php").write_text(tests_text, encoding="utf-8")
                        box.load_workspace(root)
                    project = Project("php", ".", "composer", "phpunit", None)
                    self.assertEqual(run_offline_regression(box, project, {"php": php})["status"], "ERROR")
                    from factory_exec.framework_binaries import PHPUNIT_NAME
                    trusted = box.load_trusted(PHPUNIT_NAME, phar)
                    self.assertEqual(trusted.read_bytes(), phar)
                    probe = box.run([php, str(trusted), "--version"], timeout=30)
                    self.assertEqual(probe.returncode, 0,
                                     (probe.stdout[-1000:], probe.stderr[-1000:]))
                    self.assertIn(b"PHPUnit 11.5.57", probe.stdout)
                    from factory_exec.regression import test_command, _exists, _parts
                    command = test_command(project)
                    self.assertFalse(_exists(box.work, _parts(command)))
                    self.assertEqual(command.argv[0], "php")
                    resolved_php = Path(php).resolve(strict=True)
                    self.assertTrue(resolved_php.is_file())
                    self.assertFalse(resolved_php.is_relative_to(box.root))
                    resolved_probe = box.run([str(resolved_php), str(trusted), "--version"], timeout=30)
                    self.assertEqual(resolved_probe.returncode, 0,
                                     (resolved_probe.stdout[-1000:], resolved_probe.stderr[-1000:]))
                    result = run_offline_regression(box, project, {"php": php}, phpunit_phar=phar)
                    if result["status"] != expected:
                        # Trusted synthetic fixture only; never log real candidate output.
                        trusted = box.trusted / "phpunit-11.5.57.phar"
                        raw = box.run([php, str(trusted), "--no-configuration", "--do-not-cache-result",
                                       "--fail-on-warning", "--fail-on-risky", "--fail-on-incomplete",
                                       "--fail-on-skipped", "--log-junit", ".factory-reports/diagnostic.xml",
                                       "tests"], timeout=30)
                        print("PHPUNIT_FIXTURE_DIAGNOSTIC", raw.returncode,
                              raw.stdout.decode("utf-8", "replace")[-3000:],
                              raw.stderr.decode("utf-8", "replace")[-3000:], flush=True)
                    self.assertEqual(result["status"], expected, result)
                    if variant == "green":
                        self.assertEqual(result["dependency_hashes"], verify_phpunit(phar))
                        self.assertFalse(result["network"])
                finally:
                    box.destroy()

    def test_isolated_java_junit_with_verified_jar(self):
        import shutil
        from factory_adapters.base import Project
        from factory_exec.framework_binaries import prepare_junit, verify_junit
        from factory_exec.regression import run_offline_regression
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted framework accreditation requires trusted public download")
            self.skipTest("trusted framework download disabled")
        tools = {"python": "/usr/bin/python3", "java": shutil.which("java"), "javac": shutil.which("javac")}
        self.assertTrue(all(tools.values()))
        jar = prepare_junit()
        fixture = REPO_ROOT / "tests" / "fixtures" / "adapters" / "java_maven"
        for variant, expected in (("green", "PASS"), ("red", "FAIL"), ("empty", "ERROR"), ("syntax", "ERROR")):
            with self.subTest(variant=variant):
                box = sbx.Sandbox()
                try:
                    with tempfile.TemporaryDirectory() as directory:
                        source = Path(directory) / "candidate"
                        shutil.copytree(fixture, source)
                        path = source / "src/main/java/factory/TextNorm.java"
                        if variant == "red":
                            path.write_bytes(path.read_bytes().replace(b".trim().toLowerCase(java.util.Locale.ROOT)", b""))
                        elif variant == "syntax":
                            path.write_bytes(path.read_bytes() + b"\n broken {{{")
                        elif variant == "empty":
                            (source / "src/test/java/factory/TextNormTest.java").unlink()
                        box.load_workspace(source)
                    project = Project("java", ".", "standalone", "junit", None)
                    self.assertEqual(run_offline_regression(box, project, tools)["status"], "ERROR")
                    result = run_offline_regression(box, project, tools, junit_jar=jar)
                    self.assertEqual(result["status"], expected, result)
                    if variant == "green":
                        self.assertEqual(result["dependency_hashes"], verify_junit(jar))
                        self.assertFalse(result["network"])
                finally:
                    box.destroy()

    def test_isolated_java_reviewed_dependency_closure(self):
        import hashlib
        import shutil
        import subprocess
        from factory_adapters.base import Project
        from factory_exec.framework_binaries import prepare_junit
        from factory_exec.java_dependencies import JarPin, prepare_java_dependencies
        from factory_exec.regression import run_offline_regression
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted framework accreditation requires trusted public download")
            self.skipTest("trusted framework download disabled")
        tools = {name: shutil.which(name) for name in ("java", "javac", "jar")}
        self.assertTrue(all(tools.values()))
        tools["python"] = "/usr/bin/python3"
        junit = prepare_junit()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "Helper.java"
            source.write_text('package fixture; public class Helper { public static String apply(String v) { return v.trim(); } }', encoding="utf-8")
            classes = root / "classes"
            classes.mkdir()
            subprocess.run([tools["javac"], "-proc:none", "-d", str(classes), str(source)], check=True, timeout=30)
            binary = root / "library.jar"
            subprocess.run([tools["jar"], "--create", "--file", str(binary), "-C", str(classes), "."], check=True, timeout=30)
            data = binary.read_bytes()
            pin = JarPin("org.example", "fixture", "1.0.0", hashlib.sha256(data).hexdigest(), len(data))
            # Synthetic dependency, no online package resolution.
            artifacts = prepare_java_dependencies((pin,), lambda url, limit: data)
            work = root / "candidate"
            main = work / "src/main/java/factory/Value.java"
            test = work / "src/test/java/factory/ValueTest.java"
            main.parent.mkdir(parents=True)
            test.parent.mkdir(parents=True)
            main.write_text('package factory; public class Value { public static String normalize(String v) { return fixture.Helper.apply(v); } }', encoding="utf-8")
            test.write_text('package factory; import org.junit.jupiter.api.Test; import static org.junit.jupiter.api.Assertions.*; public class ValueTest { @Test void value() { assertEquals("a", Value.normalize(" a ")); } }', encoding="utf-8")
            oracle = {"schema_version": "factory.oracle-tests/v1", "language": "java",
                      "module": "src/main/java/factory/Value.java", "cases": [
                          {"id": "T-1", "criterion": "AC-1", "function": "normalize",
                           "args": [" a "], "expect": {"return": "a"}}]}
            box = sbx.Sandbox()
            try:
                box.load_workspace(work)
                self.assertEqual(run_polyglot_oracle(box, oracle, call_timeout=60)[0].status, "error")
                self.assertEqual(run_polyglot_oracle(box, oracle, call_timeout=60,
                                                    java_pins=(pin,), java_artifacts=artifacts)[0].status, "pass")
                result = run_offline_regression(box, Project("java", ".", "standalone", "junit", None),
                                                tools, junit_jar=junit,
                                                java_pins=(pin,), java_artifacts=artifacts)
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["dependency_hashes"][pin.coordinate], pin.sha256)
                self.assertFalse(result["network"])
            finally:
                box.destroy()

    def test_reviewed_repository_visible_to_offline_sandbox(self):
        import hashlib
        from factory_exec.framework_binaries import JUNIT_NAME, JUNIT_SHA256, JUNIT_SIZE, prepare_junit
        from factory_exec.java_repository import RepositoryPin, prepare_repository, restore_repository
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted framework accreditation requires trusted public download")
            self.skipTest("trusted framework download disabled")
        jar = prepare_junit()
        pom = b"<project/>"  # synthetic, not a claim of Maven Central POM accreditation
        pins = (RepositoryPin("org.junit.platform", "junit-platform-console-standalone", "1.13.4",
                              "jar", JUNIT_SHA256, JUNIT_SIZE),
                RepositoryPin("org.junit.platform", "junit-platform-console-standalone", "1.13.4",
                              "pom", hashlib.sha256(pom).hexdigest(), len(pom)))
        data = prepare_repository(pins, lambda url, limit: jar if url.endswith(JUNIT_NAME) else pom)
        box = sbx.Sandbox()
        try:
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                restore_repository(root / "repository", pins, data)
                box.load_workspace(root)
            # The restored directory is private on the supervisor and owned by
            # the sandbox after copy; only the sandbox reads these bytes.
            for pin in pins:
                result = box.run(["/usr/bin/sha256sum", str(box.work / "repository" / pin.path)], timeout=30)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout.split()[0].decode(), pin.sha256)
        finally:
            box.destroy()

    def test_native_maven_reviewed_cache_offline(self):
        import hashlib
        import shutil
        import subprocess
        from factory_exec.java_repository import RepositoryPin, verify_repository
        from factory_exec.java_dependencies import JarPin, validate_pins
        from factory_exec.native_maven import run_native_maven
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted Maven fixture accreditation requires trusted public download")
            self.skipTest("trusted fixture download disabled")
        mvn = shutil.which("mvn")
        self.assertTrue(mvn)
        fixture = REPO_ROOT / "tests" / "fixtures" / "adapters" / "java_maven"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            trusted = root / "trusted-fixture"
            shutil.copytree(fixture, trusted)
            repository = root / "cache"
            home = root / "home"
            home.mkdir()
            settings = root / "settings.xml"
            settings.write_text("<settings/>", encoding="utf-8")
            # Only the checked-in trusted fixture runs online here. The
            # captured inventory is synthetic test evidence, not an approved
            # dependency lock for a real project.
            env = {"PATH": os.environ["PATH"], "HOME": str(home),
                   "JAVA_HOME": os.environ.get("JAVA_HOME", ""),
                   "MAVEN_OPTS": "-Duser.home=" + str(home), "MAVEN_SKIP_RC": "true",
                   "LANG": "C.UTF-8"}
            result = subprocess.run([mvn, "-B", "-q", "-s", str(settings), "-gs", str(settings),
                                     "-Dmaven.repo.local=" + str(repository), "-DforkCount=0", "package"],
                                    cwd=trusted, env=env, capture_output=True, timeout=420)
            self.assertEqual(result.returncode, 0, result.stdout[-3000:].decode("utf-8", "replace"))
            pins, artifacts = [], {}
            for path in sorted(repository.rglob("*")):
                if not path.is_file() or path.suffix not in (".jar", ".pom", ".module"):
                    continue
                parts = path.relative_to(repository).parts
                group, artifact, version = ".".join(parts[:-3]), parts[-3], parts[-2]
                data = path.read_bytes()
                pin = RepositoryPin(group, artifact, version, path.suffix[1:],
                                    hashlib.sha256(data).hexdigest(), len(data))
                if pin.path != path.relative_to(repository).as_posix():
                    self.fail("fixture requires an unsupported classifier")
                # Print only the checked-in public fixture coordinate on validation failure.
                # Do not expose untrusted task inputs or raw runtime logs.
                try:
                    validate_pins((JarPin(group, artifact, version, pin.sha256, pin.size),))
                except ExecError:
                    self.fail(f"invalid public fixture pin: {pin.path} (size={pin.size})")
                pins.append(pin)
                artifacts[pin.path] = data
            pins = tuple(pins)
            receipt = verify_repository(pins, artifacts)
            for variant in ("green", "missing"):
                box = sbx.Sandbox()
                try:
                    candidate = root / variant
                    shutil.copytree(fixture, candidate)
                    selected = pins if variant == "green" else tuple(pin for pin in pins if pin.kind == "pom")
                    selected_data = {pin.path: artifacts[pin.path] for pin in selected}
                    result = run_native_maven(box, candidate, mvn, selected, selected_data)
                    self.assertEqual(result["status"], "PASS" if variant == "green" else "ERROR", result)
                    if variant == "green":
                        self.assertEqual(result["build"], "PASS")
                        self.assertEqual(result["dependency_hashes"], receipt)
                        self.assertFalse(result["network"])
                        self.assertFalse(result["independent_acceptance"])
                finally:
                    box.destroy()

    def test_native_gradle_reviewed_repository_offline(self):
        import hashlib
        import shutil
        import subprocess
        from factory_exec.framework_binaries import JUNIT_SHA256, JUNIT_SIZE, prepare_junit
        from factory_exec.java_repository import RepositoryPin, verify_repository
        from factory_exec.native_gradle import run_native_gradle

        class FixtureSandbox(sbx.Sandbox):
            """Capture a bounded tail only for this checked-in, public test fixture.

            Production execution continues discarding all candidate output.
            No task data or credentials are passed to this diagnostic.
            """
            tail = ""

            def run_quiet(self, argv, cwd=".", timeout=600, *, local_ipc=False):
                target = (self.work / cwd).resolve()
                if not target.is_relative_to(self.work):
                    raise ExecError("fixture cwd escapes workspace")
                cmd = self._script(argv, target, False, local_ipc=local_ipc)
                with tempfile.TemporaryFile() as output:
                    try:
                        result = subprocess.run(cmd, stdin=subprocess.DEVNULL,
                                                stdout=output, stderr=subprocess.STDOUT,
                                                timeout=timeout)
                        output.seek(max(0, output.tell() - 8192))
                        self.tail = output.read(8192).decode("utf-8", "replace")
                        return result.returncode
                    finally:
                        stopped = sbx._sudo("pkill", "-KILL", "-u", sbx.USER)
                        if stopped.returncode not in (0, 1):
                            raise ExecError("fixture process did not quiesce")
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted Gradle fixture accreditation requires trusted public download")
            self.skipTest("trusted fixture download disabled")
        gradle = shutil.which("gradle")
        self.assertTrue(gradle)
        jar = prepare_junit()
        group, artifact, version = "org.junit.platform", "junit-platform-console-standalone", "1.13.4"
        # Minimal test-only metadata for the pinned standalone framework.
        pom = (f'<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
               f'<groupId>{group}</groupId><artifactId>{artifact}</artifactId>'
               f'<version>{version}</version></project>').encode()
        pins = (RepositoryPin(group, artifact, version, "jar", JUNIT_SHA256, JUNIT_SIZE),
                RepositoryPin(group, artifact, version, "pom", hashlib.sha256(pom).hexdigest(), len(pom)))
        artifacts = {pins[0].path: jar, pins[1].path: pom}
        receipt = verify_repository(pins, artifacts)
        fixture = REPO_ROOT / "tests" / "fixtures" / "adapters" / "java_gradle"
        with tempfile.TemporaryDirectory() as directory:
            for variant in ("green", "missing"):
                candidate = Path(directory) / variant
                shutil.copytree(fixture, candidate)
                (candidate / "build.gradle").write_text(
                    "plugins { id 'java' }\n"
                    "dependencies { testImplementation 'org.junit.platform:junit-platform-console-standalone:1.13.4' }\n"
                    "test { useJUnitPlatform(); maxParallelForks = 1; maxHeapSize = '128m' }\n",
                    encoding="utf-8")
                selected = pins if variant == "green" else (pins[1],)
                data = {pin.path: artifacts[pin.path] for pin in selected}
                box = FixtureSandbox()
                try:
                    result = run_native_gradle(box, candidate, gradle, selected, data)
                    self.assertEqual(result["status"], "PASS" if variant == "green" else "ERROR",
                                     (result, box.tail))
                    if variant == "green":
                        self.assertEqual(result["build"], "PASS")
                        self.assertEqual(result["dependency_hashes"], receipt)
                        self.assertFalse(result["network"])
                        self.assertFalse(result["independent_acceptance"])
                finally:
                    box.destroy()

    def test_native_pnpm_and_composer_archive_install_offline(self):
        import base64
        import hashlib
        import io
        import shutil
        import zipfile
        from factory_exec.native_packages import ArchivePin, prepare_npm_archives, prepare_pnpm, install_native_packages
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted package archive accreditation requires trusted public download")
            self.skipTest("trusted fixture download disabled")
        node, composer = shutil.which("node"), shutil.which("composer")
        self.assertTrue(node and composer)
        pin = ArchivePin("ansi-regex", "5.0.1", base64.b64decode(
            "quJQXlTSUGL2LH9SUXo8VwsY4soanhgo6LNSm84E1LBcE8s3O0wpdiRzyR9z/ZZJMlMWv37qOOb9pdJlMUEKFQ==").hex())
        data = prepare_npm_archives((pin,))
        pnpm = prepare_pnpm()
        box = sbx.Sandbox()
        try:
            result = install_native_packages(box, "pnpm", (pin,), data, node, pnpm_archive=pnpm)
            self.assertEqual(result["status"], "PASS", result)
            self.assertEqual(box.run_quiet([node, "-e",
                "if (!require('ansi-regex')().test('\\u001b[31m')) process.exit(1)"], timeout=30), 0)
            self.assertEqual(result["dependency_hashes"], {pin.name: pin.sha512})
        finally:
            box.destroy()
        # Synthetic ZIP is a fixture, not a claim of production Packagist
        # acquisition. Native Composer still installs and generates autoload.
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("composer.json", json.dumps({"name": "factory/demo", "version": "1.0.0",
                "type": "library", "autoload": {"psr-4": {"FactoryDemo\\": "src/"}}}))
            archive.writestr("src/Value.php", "<?php namespace FactoryDemo; class Value { public static function get() { return 42; } }")
        payload = buffer.getvalue()
        pin = ArchivePin("factory/demo", "1.0.0", hashlib.sha512(payload).hexdigest())
        box = sbx.Sandbox()
        try:
            result = install_native_packages(box, "composer", (pin,), {pin.name: payload}, composer)
            self.assertEqual(result["status"], "PASS", result)
            self.assertEqual(box.run_quiet(["/usr/bin/php", "-r",
                "require 'vendor/autoload.php'; exit(\\FactoryDemo\\Value::get() === 42 ? 0 : 1);"], timeout=30), 0)
            self.assertEqual(result["dependency_hashes"], {pin.name: pin.sha512})
        finally:
            box.destroy()

    def test_native_package_transitive_closures(self):
        import base64
        import hashlib
        import io
        import shutil
        import zipfile
        from factory_exec.native_packages import ArchivePin, prepare_npm_archives, prepare_pnpm, install_native_packages
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted transitive fixture accreditation requires trusted public download")
            self.skipTest("trusted fixture download disabled")
        node, composer = shutil.which("node"), shutil.which("composer")
        self.assertTrue(node and composer)
        pins = tuple(ArchivePin(name, version, base64.b64decode(integrity).hex())
                     for name, version, integrity in (
            ("strip-ansi", "6.0.1",
             "Y38VPSHcqkFrCpFnQ9vuSXmquuv5oXOKpGeT6aGrr3o3Gc9AlVa6JBfUSOCnbxGGZF+/0ooI7KrPuUSztUdU5A=="),
            ("ansi-regex", "5.0.1",
             "quJQXlTSUGL2LH9SUXo8VwsY4soanhgo6LNSm84E1LBcE8s3O0wpdiRzyR9z/ZZJMlMWv37qOOb9pdJlMUEKFQ==")))
        data, pnpm = prepare_npm_archives(pins), prepare_pnpm()
        for selected in (pins, pins[:1]):
            box = sbx.Sandbox()
            try:
                result = install_native_packages(box, "pnpm", selected,
                    {pin.name: data[pin.name] for pin in selected}, node, pnpm_archive=pnpm)
                self.assertEqual(result["status"], "PASS" if selected == pins else "ERROR", result)
                if selected == pins:
                    self.assertEqual(box.run_quiet([node, "-e",
                        "if (require('strip-ansi')('\\u001b[31mred\\u001b[39m') !== 'red') process.exit(1)"],
                        timeout=30), 0)
                    # A hidden physical package must not be accepted just
                    # because all the approved top-level packages still exist.
                    self.assertEqual(box.run_quiet(["/usr/bin/python3", "-I", "-c",
                        "from pathlib import Path; p=Path('node_modules/.pnpm/unapproved/node_modules/unapproved');"
                        "p.mkdir(parents=True); (p/'package.json').write_text('{\"name\":\"unapproved\",\"version\":\"1.0.0\"}')"],
                        timeout=30), 0)
                    self.assertNotEqual(box.run_quiet(["/usr/bin/python3", "-I", "-S",
                        str(box.trusted / "verify-package-identities.py"), "pnpm",
                        str(box.trusted / "package-identities.json")], timeout=30), 0)
            finally:
                box.destroy()

        def archive(name, namespace, source, requires):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as output:
                output.writestr("composer.json", json.dumps({"name": name, "version": "1.0.0",
                    "type": "library", "require": requires, "autoload": {"psr-4": {namespace + "\\": "src/"}}}))
                output.writestr("src/Value.php", source)
            payload = buffer.getvalue()
            return ArchivePin(name, "1.0.0", hashlib.sha512(payload).hexdigest()), payload
        first, first_bytes = archive("factory/outer", "OuterFixture",
            "<?php namespace OuterFixture; class Value { public static function get() { return \\InnerFixture\\Value::get(); } }",
            {"factory/inner": "1.0.0"})
        second, second_bytes = archive("factory/inner", "InnerFixture",
            "<?php namespace InnerFixture; class Value { public static function get() { return 42; } }", {})
        all_data = {first.name: first_bytes, second.name: second_bytes}
        for selected in ((first, second), (first,)):
            box = sbx.Sandbox()
            try:
                result = install_native_packages(box, "composer", selected,
                    {pin.name: all_data[pin.name] for pin in selected}, composer)
                self.assertEqual(result["status"], "PASS" if len(selected) == 2 else "ERROR", result)
                if len(selected) == 2:
                    self.assertEqual(box.run_quiet(["/usr/bin/php", "-r",
                        "require 'vendor/autoload.php'; exit(\\OuterFixture\\Value::get() === 42 ? 0 : 1);"],
                        timeout=30), 0)
            finally:
                box.destroy()

    def test_discover_public_composer_fixture_archive(self):
        """Discovery only: record immutable public archive digest for subsequent review."""
        import hashlib
        import io
        import zipfile
        from factory_exec.dependencies import _fetch
        from factory_exec.native_packages import MAX_ARCHIVE
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted Composer fixture discovery requires public download")
            self.skipTest("trusted fixture download disabled")
        commit = "f16e1d5863e37f8d8c2a01719f5b34baa2b714d3"
        data = _fetch("https://codeload.github.com/php-fig/log/zip/" + commit, MAX_ARCHIVE)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            matches = [entry for entry in archive.infolist()
                       if entry.filename.count("/") == 1 and entry.filename.endswith("/composer.json")]
            self.assertEqual(len(matches), 1)
            self.assertLessEqual(matches[0].file_size, 65536)
            self.assertEqual(json.loads(archive.read(matches[0]))["name"], "psr/log")
        print("COMPOSER_PUBLIC_FIXTURE_DISCOVERY", commit, len(data), hashlib.sha512(data).hexdigest(), flush=True)

    def test_native_public_composer_and_node_application_oracles(self):
        import base64
        import shutil
        from factory_adapters.base import Project
        from factory_exec.framework_binaries import prepare_phpunit
        from factory_exec.native_packages import (ArchivePin, ComposerSource, prepare_composer_archives,
            prepare_npm_archives, prepare_pnpm, install_native_packages)
        from factory_exec.regression import run_offline_regression
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted native application fixture requires public download")
            self.skipTest("trusted fixture download disabled")
        php, composer, node = shutil.which("php"), shutil.which("composer"), shutil.which("node")
        self.assertTrue(php and composer and node)
        # Public ZIP independently pinned from exact immutable archive discovery
        # in hosted Core CI. Not an enrollment.
        pin = ArchivePin("psr/log", "3.0.2",
            "4e2628c02f024e7627d65ac692a465c8d7ae676d6534a7983716ad96879e0a0e89c2d016d6f46da788bf34b7d19df2515540293153572a496c68b0c70131c950")
        source = ComposerSource(pin.name, "php-fig/log", "f16e1d5863e37f8d8c2a01719f5b34baa2b714d3")
        data = prepare_composer_archives((pin,), (source,))
        phar = prepare_phpunit()
        tests = {"schema_version": "factory.oracle-tests/v1", "language": "php",
                 "module": "src/value.php", "cases": [
                 {"id": "T-1", "criterion": "AC-1", "function": "normalize",
                  "args": ["  ERROR "], "expect": {"return": "error"}}]}
        for variant, expected in (("green", "PASS"), ("red", "FAIL")):
            box = sbx.Sandbox()
            try:
                expression = "\\Psr\\Log\\LogLevel::ERROR" if variant == "green" else "$v"
                tree = {"src/value.php": ("<?php require_once __DIR__ . '/../vendor/autoload.php'; "
                    "function normalize(string $v): string { return " + expression + "; }").encode(),
                    "tests/ValueTest.php": b"<?php require_once __DIR__ . '/../src/value.php'; final class ValueTest extends \\PHPUnit\\Framework\\TestCase { public function testNormalize(): void { $this->assertSame('error', normalize(' ERROR ')); } }"}
                result = install_native_packages(box, "composer", (pin,), data, composer,
                                                 source_tree=tree, composer_public=True)
                self.assertEqual(result["status"], "PASS", result)
                oracle = run_polyglot_oracle(box, tests)
                self.assertEqual(classify(oracle, "green" if variant == "green" else "red", False)[0],
                                 "PASS" if variant == "green" else "RED", oracle)
                # The regression is a separate diagnostic, not oracle authority.
                regression = run_offline_regression(box, Project("php", ".", "composer", "phpunit", None),
                                                    {"php": php}, phpunit_phar=phar)
                self.assertEqual(regression["status"], expected, regression)
            finally:
                box.destroy()
        npm = ArchivePin("ansi-regex", "5.0.1", base64.b64decode(
            "quJQXlTSUGL2LH9SUXo8VwsY4soanhgo6LNSm84E1LBcE8s3O0wpdiRzyR9z/ZZJMlMWv37qOOb9pdJlMUEKFQ==").hex())
        box = sbx.Sandbox()
        try:
            result = install_native_packages(box, "pnpm", (npm,), prepare_npm_archives((npm,)), node,
                pnpm_archive=prepare_pnpm(), source_tree={"src/value.cjs":
                    b"exports.normalize = v => require('ansi-regex')().test(v);"})
            self.assertEqual(result["status"], "PASS", result)
            tests = {"schema_version": "factory.oracle-tests/v1", "language": "javascript",
                     "module": "src/value.cjs", "cases": [
                     {"id": "T-1", "criterion": "AC-1", "function": "normalize",
                      "args": ["\u001b[31m"], "expect": {"return": True}}]}
            oracle = run_polyglot_oracle(box, tests)
            self.assertEqual(classify(oracle, "green", False)[0], "PASS", oracle)
        finally:
            box.destroy()

    def test_native_pnpm_separate_framework_regression(self):
        import base64
        import shutil
        from factory_adapters.base import Project
        from factory_exec.native_packages import ArchivePin, prepare_npm_archives, prepare_pnpm, install_native_packages
        from factory_exec.node_runtime import prepare_node_runtime
        from factory_exec.regression import run_offline_regression
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted separate Node runtime requires trusted downloads")
            self.skipTest("trusted framework download disabled")
        node = shutil.which("node")
        self.assertIsNotNone(node)
        pin = ArchivePin("ansi-regex", "5.0.1", base64.b64decode(
            "quJQXlTSUGL2LH9SUXo8VwsY4soanhgo6LNSm84E1LBcE8s3O0wpdiRzyR9z/ZZJMlMWv37qOOb9pdJlMUEKFQ==").hex())
        data, pnpm = prepare_npm_archives((pin,)), prepare_pnpm()
        for framework in ("jest", "vitest"):
            with tempfile.TemporaryDirectory() as directory:
                prepared = Path(directory) / "framework"
                receipt = prepare_node_runtime(framework, prepared)
                for variant in ("green", "red"):
                    with self.subTest(framework=framework, variant=variant):
                        if framework == "jest":
                            tree = {"src/value.js": b"exports.normalize = v => require('ansi-regex')().test(v);",
                                    "tests/value.test.js": b"const {normalize}=require('../src/value.js'); test('ansi',()=>expect(normalize('\\u001b[31m')).toBe(true));"}
                            if variant == "red":
                                tree["src/value.js"] = b"exports.normalize = v => false;"
                        else:
                            tree = {"src/value.mts": b"import regex from 'ansi-regex'; export function normalize(v: string): boolean {return regex().test(v);}",
                                    "tests/value.test.mts": b"import {test,expect} from 'vitest'; import {normalize} from '../src/value.mts'; test('ansi',()=>expect(normalize('\\u001b[31m')).toBe(true));"}
                            if variant == "red":
                                tree["src/value.mts"] = b"export function normalize(v: string): boolean {return false;}"
                        box = sbx.Sandbox()
                        try:
                            result = install_native_packages(box, "pnpm", (pin,), data, node, pnpm_archive=pnpm,
                                        source_tree=tree, node_framework=(framework, prepared, receipt))
                            self.assertEqual(result["status"], "PASS", result)
                            project = Project("node", ".", "pnpm", framework, None)
                            result = run_offline_regression(box, project, {"node": node}, node_receipt=receipt,
                                                           separate_node_runtime=True)
                            self.assertEqual(result["status"], "PASS" if variant == "green" else "FAIL", result)
                            self.assertFalse(result["independent_acceptance"])
                            self.assertFalse(result["network"])
                        finally:
                            box.destroy()

    def test_native_pnpm_multi_version_graph(self):
        import base64
        import hashlib
        import io
        import shutil
        import tarfile
        from factory_exec.native_packages import ArchivePin, coordinate, prepare_npm_archives, prepare_pnpm, install_native_packages
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted multi-version graph requires trusted downloads")
            self.skipTest("trusted fixture download disabled")
        node = shutil.which("node")
        self.assertIsNotNone(node)
        pins = tuple(ArchivePin("picomatch", version, base64.b64decode(integrity).hex())
                     for version, integrity in (
                         ("2.3.2", "V7+vQEJ06Z+c5tSye8S+nHUfI51xoXIXjHQ99cQtKUkQqqO1kO/KCJUfZXuB47h/YBlDhah2H3hdUGXn8ie0oA=="),
                         ("4.0.7", "qcJu88Q2IWqJsDD529JKMdwGm/dvInW4HvQnRwiH9JtihJvzGOscDtHE3x1pBKeUOTysQ8kVmLnJ2kJu7yhcGA==")))
        data = prepare_npm_archives(pins, multiple=True)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            files = {"package/package.json": json.dumps({"name": "factory-outer", "version": "1.0.0",
                "main": "index.js", "dependencies": {"picomatch": "2.3.2"}}).encode(),
                "package/index.js": b"module.exports = require('picomatch/package.json').version;"}
            for name, payload in files.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(payload)
                archive.addfile(entry, io.BytesIO(payload))
        payload = buffer.getvalue()
        outer = ArchivePin("factory-outer", "1.0.0", hashlib.sha512(payload).hexdigest())
        pins += (outer,)
        data[coordinate(outer)] = payload
        graph = {"roots": {"factory-outer": "factory-outer@1.0.0", "picomatch": "picomatch@4.0.7"},
                 "edges": {"factory-outer@1.0.0": {"picomatch": "picomatch@2.3.2"},
                           "picomatch@2.3.2": {}, "picomatch@4.0.7": {}}}
        pnpm = prepare_pnpm()
        box = sbx.Sandbox()
        try:
            result = install_native_packages(box, "pnpm", pins, data, node, pnpm_archive=pnpm, pnpm_graph=graph)
            self.assertEqual(result["status"], "PASS", result)
            self.assertEqual(box.run_quiet([node, "-e",
                "if (require('factory-outer') !== '2.3.2' || require('picomatch/package.json').version !== '4.0.7') process.exit(1)"], timeout=30), 0)
            self.assertEqual(set(result["dependency_hashes"]), set(data))
        finally:
            box.destroy()

    def test_native_package_cloud_executor_acceptance_and_regression(self):
        import base64
        from factory_exec.native_packages import ArchivePin, ComposerSource
        from factory_pipeline.package_contract import ReviewedPackages
        from factory_pipeline.cloud import PilotExecutor
        if os.environ.get("FACTORY_ADAPTER_NETWORK") != "1":
            if REQUIRE:
                self.fail("hosted cloud native executor requires trusted downloads")
            self.skipTest("trusted fixture download disabled")
        npm = ArchivePin("ansi-regex", "5.0.1", base64.b64decode(
            "quJQXlTSUGL2LH9SUXo8VwsY4soanhgo6LNSm84E1LBcE8s3O0wpdiRzyR9z/ZZJMlMWv37qOOb9pdJlMUEKFQ==").hex())
        php = ArchivePin("psr/log", "3.0.2",
            "4e2628c02f024e7627d65ac692a465c8d7ae676d6534a7983716ad96879e0a0e89c2d016d6f46da788bf34b7d19df2515540293153572a496c68b0c70131c950")
        fixtures = (
            ("javascript-jest", "javascript", ReviewedPackages("pnpm", (npm,), (),
                {"roots": {"ansi-regex": "ansi-regex@5.0.1"}, "edges": {"ansi-regex@5.0.1": {}}}),
             "src/value.js", b"exports.normalize = v => require('ansi-regex')().test(v);",
             b"exports.normalize = v => false;",
             "tests/value.test.js",
             b"const {normalize}=require('../src/value.js'); test('ansi',()=>expect(normalize('\\u001b[31m')).toBe(true));",
             "\u001b[31m", True, "application:ansi-regex@5.0.1"),
            ("php-phpunit", "php", ReviewedPackages("composer", (php,),
                (ComposerSource(php.name, "php-fig/log", "f16e1d5863e37f8d8c2a01719f5b34baa2b714d3"),)),
             "src/value.php",
             b"<?php require_once __DIR__ . '/../vendor/autoload.php'; function normalize(string $v): string {return \\Psr\\Log\\LogLevel::ERROR;}",
             b"<?php function normalize(string $v): string {return $v;}",
             "tests/ValueTest.php",
             b"<?php require_once __DIR__ . '/../src/value.php'; final class ValueTest extends \\PHPUnit\\Framework\\TestCase { public function testNormalize(): void { $this->assertSame('error', normalize(' ERROR ')); } }",
             " ERROR ", "error", "application:psr/log"))
        for toolchain, language, contract, module, green, red, test_path, test, arg, expected, key in fixtures:
            with self.subTest(toolchain=toolchain):
                executor = PilotExecutor(toolchain, native_packages=contract)
                cases = {"schema_version": "factory.oracle-tests/v1", "language": language, "module": module,
                         "cases": [{"id": "T-1", "criterion": "AC-1", "function": "normalize",
                                    "args": [arg], "expect": {"return": expected}}]}
                self.assertEqual(classify(executor.acceptance({module: red, test_path: test}, cases, "red"),
                                          "red", False)[0], "RED")
                tree = {module: green, test_path: test}
                self.assertEqual(classify(executor.acceptance(tree, cases, "green"), "green", False)[0], "PASS")
                result = executor.regression(tree)
                self.assertEqual(result["status"], "PASS", result)
                self.assertEqual(result["dependency_hashes"][key], contract.pins[0].sha512)
                self.assertFalse(result["network"])
                self.assertFalse(result["independent_acceptance"])

    def test_adapter_commands_run_inside_sandbox(self):
        from factory_adapters.base import detect_projects
        from factory_adapters.run import run
        box = sbx.Sandbox()
        try:
            box.load_workspace(REPO_ROOT / "tests" / "fixtures" / "adapters" / "python_unittest")
            ex = sbx.SandboxExecutor(box, {"python": "/usr/bin/python3"})
            res = run(detect_projects(box.work)[0], box.work, ex, purposes=("syntax", "test"))
            self.assertEqual(res["tests"].status, "PASS", (res["tests"].reason, res["steps"][-1].stdout_tail))
            self.assertTrue(str(res["steps"][-1].command.argv[0]).startswith("/usr/bin/python3"))
        finally:
            box.destroy()

    def test_missing_module_is_red_only_when_new(self):
        box = sbx.Sandbox()
        try:
            box.load_workspace(Path(tempfile.mkdtemp()))
            results = run_oracle(box, TESTS)
            self.assertEqual(classify(results, "red", True)[0], "RED")
            self.assertEqual(classify(results, "red", False)[0], "ERROR")
        finally:
            box.destroy()


if __name__ == "__main__":
    unittest.main()
