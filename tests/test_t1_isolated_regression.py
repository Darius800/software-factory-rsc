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

    def test_reserved_candidate_module_names_are_refused(self):
        tests = b"import unittest\nclass T(unittest.TestCase):\n    def test_x(self):\n        pass\n"
        self.assertEqual(regression({"json.py": b"x = 1\n", "tests/test_x.py": tests}, changed=("json.py",)), "ERROR")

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

    def test_module_names_come_from_changed_source_files_only(self):
        self.assertEqual(cloud.isolated_modules(["pkg/__init__.py", "pkg/mod.py", "tests/test_mod.py",
                                                 "README.md", "m.py"]), ["m", "pkg", "pkg.mod"])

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
