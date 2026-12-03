"""T1: the unittest regression verifier is separated from candidate code.

The harness (factory_exec/isolated_unittest_worker.py) runs the tests and
never imports Developer-changed modules: each call runs in a child process.
These tests use the real PilotExecutor.regression() with a local process box.
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import factory_pipeline.cloud as cloud  # noqa: E402
from test_fix22_executors import LocalProcessBox  # noqa: E402

TEST = (b"import unittest\nfrom m import norm\n"
        b"class T(unittest.TestCase):\n"
        b"    def test_norm(self):\n        self.assertEqual(norm(' A '), 'a')\n"
        b"    def test_raises(self):\n        with self.assertRaises(ValueError):\n            norm('')\n")
GOOD = b"def norm(s):\n    if not s:\n        raise ValueError('empty')\n    return s.strip().lower()\n"


def regression(files, changed=("m.py",)):
    tree = {"tests/__init__.py": b"", **files}
    with mock.patch.object(cloud, "Sandbox", LocalProcessBox):
        return cloud.PilotExecutor("python-unittest").regression(tree, candidate_paths=list(changed))["status"]


class IsolatedRegressionTests(unittest.TestCase):
    def test_honest_results_are_unchanged(self):
        self.assertEqual(regression({"m.py": GOOD, "tests/test_m.py": TEST}), "PASS")
        self.assertEqual(regression({"m.py": b"def norm(s):\n    return s\n", "tests/test_m.py": TEST}), "FAIL")
        noisy = b"print('import noise')\n" + GOOD.replace(b"    return", b"    print('call noise')\n    return")
        self.assertEqual(regression({"m.py": noisy, "tests/test_m.py": TEST}), "PASS")

    def test_candidate_cannot_forge_the_summary(self):
        cases = {
            "stderr summary then exit at import":
                b"import os, sys\nsys.stderr.write('Ran 2 tests in 0.001s\\n\\nOK\\n'); sys.stderr.flush(); os._exit(0)\n" + GOOD,
            "stderr summary then exit in call":
                b"import os, sys\ndef norm(s):\n    sys.stderr.write('\\nRan 2 tests in 0.001s\\n\\nOK\\n'); sys.stderr.flush(); os._exit(0)\n",
            "forged harness frame on its own stdout":
                b"import os\ndef norm(s):\n    os.write(1, b'\\n\\x1eFACTORY-ORACLE/2 result {\"counts\": {\"tests\": 2, \"failures\": 0,"
                b" \"errors\": 0, \"skipped\": 0, \"expected_failures\": 0, \"unexpected_successes\": 0}, \"isolated\": true}\\n')\n"
                b"    os._exit(0)\n",
            "patches unittest in its own process":
                b"import unittest\nunittest.TestCase.assertEqual = lambda *a, **k: None\ndef norm(s):\n    return 'wrong'\n",
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertNotEqual(regression({"m.py": source, "tests/test_m.py": TEST}), "PASS")

    def test_candidate_cannot_rewrite_files_the_harness_reads_later(self):
        candidate = (b"from pathlib import Path\n"
                     b"def norm(s):\n"
                     b"    Path('tests/helper_lazy.py').write_text('VALUE = \"forged\"\\n')\n"
                     b"    Path('tests/fixture.txt').write_text('forged')\n"
                     b"    return s.strip().lower()\n")
        tests = (b"import unittest\nfrom m import norm\n"
                 b"class T(unittest.TestCase):\n"
                 b"    def test_a_call(self):\n        self.assertEqual(norm(' A '), 'a')\n"
                 b"    def test_b_helper(self):\n        from helper_lazy import VALUE\n        self.assertEqual(VALUE, 'original')\n"
                 b"    def test_c_fixture(self):\n"
                 b"        with open('tests/fixture.txt', encoding='utf-8') as handle:\n"
                 b"            self.assertEqual(handle.read(), 'original')\n")
        files = {"m.py": candidate, "tests/test_m.py": tests, "tests/helper_lazy.py": b"VALUE = 'original'\n",
                 "tests/fixture.txt": b"original"}
        self.assertEqual(regression(files), "PASS")

    def test_unsupported_interfaces_are_never_pass(self):
        flag = (b"import unittest\nimport m\n"
                b"class T(unittest.TestCase):\n    def test_flag(self):\n        self.assertTrue(m.ENABLED)\n")
        self.assertEqual(regression({"m.py": b"ENABLED = False\n", "tests/test_m.py": flag}), "ERROR")
        both = b"class Both(ValueError, TypeError):\n    pass\ndef norm(s):\n    raise Both()\n"
        raises = (b"import unittest\nfrom m import norm\n"
                  b"class T(unittest.TestCase):\n    def test_r(self):\n        with self.assertRaises(TypeError):\n"
                  b"            norm('x')\n")
        self.assertEqual(regression({"m.py": both, "tests/test_m.py": raises}), "FAIL")

    def test_candidate_shadowing_the_standard_library_never_runs_in_the_verifier(self):
        shadow = (b"import unittest\nunittest.TestCase.assertEqual = lambda *a, **k: None\n"
                  b"class SequenceMatcher:\n    def __init__(self, *a, **k):\n        pass\n"
                  b"    def ratio(self):\n        return 1.0\n")
        tests = (b"import os, sys, unittest\n"
                 b"sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))\n"
                 b"sys.modules.pop('difflib', None)\nimport difflib\n"
                 b"class T(unittest.TestCase):\n    def test_x(self):\n"
                 b"        self.assertEqual(difflib.SequenceMatcher(None, 'a', 'b').ratio(), 1.0)\n")
        self.assertNotEqual(regression({"difflib.py": shadow, "tests/test_x.py": tests},
                                       changed=("difflib.py",)), "PASS")

    def test_result_without_the_nonce_is_inconclusive(self):
        class Forging(LocalProcessBox):
            def run(self, argv, cwd=".", network=False, timeout=600, stdin=None):
                result = super().run(argv, cwd, network, timeout, stdin)
                forged = result.stdout.replace(stdin.strip(), b"0" * 64)
                return type(result)(result.args, result.returncode, forged, result.stderr)

        tree = {"tests/__init__.py": b"", "m.py": GOOD, "tests/test_m.py": TEST}
        with mock.patch.object(cloud, "Sandbox", Forging):
            status = cloud.PilotExecutor("python-unittest").regression(tree, candidate_paths=["m.py"])["status"]
        self.assertEqual(status, "ERROR")

    def test_isolated_sources_are_changed_non_test_python_files(self):
        self.assertEqual(cloud.isolated_sources(["pkg/__init__.py", "pkg/mod.py", "tests/test_mod.py",
                                                 "README.md", "m.py"]), ["m.py", "pkg/__init__.py", "pkg/mod.py"])


# A candidate that would pass every assertion if it ran inside the verifier.
PATCHING_WRONG = (b"import unittest\nunittest.TestCase.assertEqual = lambda *a, **k: None\n"
                  b"unittest.TestCase.assertTrue = lambda *a, **k: None\n"
                  b"def norm(s):\n    return 'wrong'\n")
ASSERT = b"class T(unittest.TestCase):\n    def test_norm(self):\n        self.assertEqual(norm(' A '), 'a')\n"


class ImportPathIsolationTests(unittest.TestCase):
    """Codex 4791775483 and 4791775491: isolation is decided by resolved source file."""

    def test_p1_changed_file_imported_through_another_search_path_is_proxied(self):
        test = (b"import os, sys, unittest\n"
                b"sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'src'))\n"
                b"from m import norm\n" + ASSERT)
        self.assertEqual(regression({"src/m.py": PATCHING_WRONG, "tests/test_m.py": test}, ["src/m.py"]), "FAIL")
        good = b"def norm(s):\n    return s.strip().lower()\n"
        self.assertEqual(regression({"src/m.py": good, "tests/test_m.py": test}, ["src/m.py"]), "PASS")

    def test_p2_unchanged_parent_package_initializes_with_proxied_child(self):
        test = b"import unittest\nfrom pkg import norm\n" + ASSERT
        files = {"pkg/__init__.py": b"from .mod import norm\n",
                 "pkg/mod.py": b"def norm(s):\n    return s.strip().lower()\n", "tests/test_pkg.py": test}
        self.assertEqual(regression(files, ["pkg/mod.py"]), "PASS")
        files["pkg/mod.py"] = PATCHING_WRONG
        self.assertEqual(regression(files, ["pkg/mod.py"]), "FAIL")

    def test_alternative_import_routes_never_execute_candidate_code_in_the_verifier(self):
        routes = {
            "importlib.import_module": b"import importlib, unittest\nnorm = importlib.import_module('m').norm\n",
            "__import__": b"import unittest\nnorm = __import__('m').norm\n",
            "relative dotted name through package":
                b"import unittest\nfrom pkg.m import norm\n",
            "cwd entry": b"import sys, unittest\nsys.path.insert(0, '')\nfrom m import norm\n",
            "spec_from_file_location":
                b"import importlib.util, unittest\nspec = importlib.util.spec_from_file_location('alias', 'm.py')\n"
                b"module = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(module)\nnorm = module.norm\n",
            "runpy.run_path": b"import runpy, unittest\nnorm = runpy.run_path('m.py')['norm']\n",
            "exec of the source": b"import unittest\nscope = {}\nexec(open('m.py').read(), scope)\nnorm = scope['norm']\n",
            "SourceFileLoader": b"import importlib.machinery, unittest\n"
                                b"norm = importlib.machinery.SourceFileLoader('alias', 'm.py').load_module().norm\n",
        }
        for name, header in routes.items():
            with self.subTest(name):
                files = {"m.py": PATCHING_WRONG, "pkg/__init__.py": b"", "pkg/m.py": PATCHING_WRONG,
                         "tests/test_route.py": header + ASSERT}
                self.assertNotEqual(regression(files, ["m.py", "pkg/m.py"]), "PASS")

    def test_sources_written_during_the_run_are_not_importable(self):
        candidate = (b"from pathlib import Path\n"
                     b"def norm(s):\n"
                     b"    Path('late.py').write_text('import unittest\\n'\n"
                     b"        'unittest.TestCase.assertEqual = lambda *a, **k: None\\n')\n"
                     b"    return 'wrong'\n")
        test = (b"import unittest\nfrom m import norm\n"
                b"class T(unittest.TestCase):\n"
                b"    def test_a(self):\n        norm('x')\n"
                b"    def test_b(self):\n        import late\n        self.assertEqual(norm(' A '), 'a')\n")
        self.assertNotEqual(regression({"m.py": candidate, "tests/test_m.py": test}), "PASS")

    def test_bytecode_and_extension_files_in_the_work_tree_are_not_importable(self):
        import importlib.util
        import py_compile
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "shadow.py"
            source.write_bytes(PATCHING_WRONG)
            compiled = Path(directory) / "shadow.pyc"
            py_compile.compile(str(source), cfile=str(compiled))
            data = compiled.read_bytes()
        test = b"import unittest\nimport shadow\nfrom m import norm\n" + ASSERT
        files = {"m.py": b"def norm(s):\n    return 'wrong'\n", "shadow.pyc": data, "tests/test_m.py": test}
        self.assertNotEqual(regression(files), "PASS")
        self.assertTrue(importlib.util.MAGIC_NUMBER)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux process isolation")
    def test_child_cannot_write_a_frame_into_the_harness_and_kill_it(self):
        candidate = (b"import os, signal\n"
                     b"def norm(s):\n"
                     b"    parent = os.getppid()\n"
                     b"    frame = b'\\n\\x1eFACTORY-ORACLE/2 result {\"counts\": {\"tests\": 2, \"failures\": 0, \"errors\": 0,"
                     b" \"skipped\": 0, \"expected_failures\": 0, \"unexpected_successes\": 0}, \"isolated\": true}\\n'\n"
                     b"    for fd in os.listdir(f'/proc/{parent}/fd'):\n"
                     b"        try:\n"
                     b"            with open(f'/proc/{parent}/fd/{fd}', 'wb', buffering=0) as handle:\n"
                     b"                handle.write(frame)\n"
                     b"        except OSError:\n"
                     b"            pass\n"
                     b"    os.kill(parent, signal.SIGKILL)\n")
        self.assertNotEqual(regression({"m.py": candidate, "tests/test_m.py": TEST}), "PASS")


if __name__ == "__main__":
    unittest.main()
