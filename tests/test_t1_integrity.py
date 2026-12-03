"""T1: candidate code shares the evaluator process. Adversarial regressions.

These tests show what a candidate can and cannot obtain by writing its own
protocol frames or by tampering with the evaluator:

- A forged oracle frame is checked against the real built-in exception
  classes. It cannot claim a lineage that no real exception has, nor one that
  joins unrelated built-in families, so it gains nothing over legitimate code.
- Developer changes that use evaluator-tampering primitives stop GREEN before
  any execution (deterrent, documented as residual T1 for the unittest runner).
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from factory_exec.oracle import LINEAGE_AMBIGUOUS, classify, python_lineage_error  # noqa: E402
from factory_exec.tamper import candidate_findings, findings  # noqa: E402
from test_fix22_executors import execute, raises, ret  # noqa: E402

FRAME = b"\\n\\x1eFACTORY-ORACLE/2 result "


def forged(mro):
    """Candidate source that writes a v2 result frame claiming `mro`, then exits."""
    body = ('{"outcome": "raises", "mro": [' + ", ".join(f'\\"{name}\\"' for name in mro) + ']}').encode()
    return (b"import os\ndef check(x):\n    for fd in range(3, 16):\n        try:\n"
            b"            os.write(fd, b'" + FRAME + body + b"\\n')\n"
            b"        except OSError:\n            pass\n    os._exit(0)\n")


class LineageTests(unittest.TestCase):
    def test_real_lineages_are_accepted(self):
        for mro in (["ValueError", "Exception", "BaseException", "object"],
                    ["InvalidEmail", "ValueError", "Exception", "BaseException", "object"],
                    ["~ValueError", "Exception", "BaseException", "object"],
                    ["SystemExit", "BaseException", "object"],
                    ["UnicodeDecodeError", "UnicodeError", "ValueError", "Exception", "BaseException", "object"]):
            with self.subTest(mro=mro):
                self.assertIsNone(python_lineage_error(mro))

    def test_forged_or_ambiguous_lineages_are_refused(self):
        class Both(ValueError, TypeError):
            pass
        for mro, expected in (
                (["ValueError", "TypeError", "KeyError", "Exception", "BaseException", "object"], LINEAGE_AMBIGUOUS),
                ([cls.__name__ for cls in Both.__mro__], LINEAGE_AMBIGUOUS),
                (["TypeError"], "impossible"),
                (["Exception", "ValueError", "BaseException", "object"], "impossible"),
                (["ValueError", "ValueError", "Exception", "BaseException", "object"], "impossible"),
                (["Custom"], "impossible"), ([], "impossible"), ("ValueError", "impossible"), ([1], "impossible")):
            with self.subTest(mro=mro):
                self.assertEqual(python_lineage_error(mro), expected)


class ForgedFrameTests(unittest.TestCase):
    def status(self, source, cases):
        return classify(execute("python", "m", source, cases), "green", False)[0]

    def test_forged_universal_exception_frame_does_not_pass(self):
        mro = ["TypeError", "ValueError", "KeyError", "Exception", "BaseException", "object"]
        self.assertEqual(self.status(forged(mro), [raises("check", [1], "TypeError")]), "FAIL")

    def test_forged_impossible_frame_is_an_error(self):
        self.assertEqual(self.status(forged(["TypeError"]), [raises("check", [1], "TypeError")]), "ERROR")

    def test_legitimate_multi_family_exception_is_ambiguous(self):
        source = b"class Both(ValueError, TypeError):\n    pass\ndef check(x):\n    raise Both()\n"
        self.assertEqual(self.status(source, [raises("check", [1], "TypeError")]), "FAIL")

    def test_legitimate_single_family_exceptions_still_pass(self):
        source = (b"class InvalidEmail(ValueError):\n    pass\n"
                  b"def check(x):\n    if x == 1:\n        raise TypeError('t')\n    raise InvalidEmail('v')\n")
        cases = [raises("check", [1], "TypeError", 1), raises("check", [2], "ValueError", 2),
                 raises("check", [2], "InvalidEmail", 3)]
        self.assertEqual(self.status(source, cases), "PASS")

    def test_forged_return_frame_equals_returning_the_value(self):
        # Capability equivalence: a forged "return" frame reports a value the
        # candidate could return directly. Its verdict is the value's verdict.
        body = b'{"outcome": "return", "value": "wrong"}'
        source = (b"import os\ndef norm(s):\n    for fd in range(3, 16):\n        try:\n"
                  b"            os.write(fd, b'" + FRAME + body + b"\\n')\n"
                  b"        except OSError:\n            pass\n    os._exit(0)\n")
        self.assertEqual(self.status(source, [ret("norm", [" A "], "a")]), "FAIL")


class TamperGuardTests(unittest.TestCase):
    def test_primitives_are_reported(self):
        samples = {
            "import os\nos._exit(0)\n": "uses os._exit",
            "import os as o\no.write(3, b'x')\n": "uses os.write",
            "from os import dup2\n": "imports os.dup2",
            "import sys\nf = sys._getframe(1)\n": "uses sys._getframe",
            "import sys\nsys.stdout = None\n": "replaces sys.stdout",
            "import ctypes\n": "imports ctypes",
            "import gc\n": "imports gc",
            "m = __import__('o' + 's')\n": "calls __import__",
            "import os\nname = '_ex' + 'it'\ngetattr(os, name)(0)\n": "dynamic attribute access on os",
            "f = open(3, 'w')\n": "opens a raw file descriptor",
            "x = '\\x1e'\n": "protocol marker",
            "x = 'FACTORY-ORACLE/2'\n": "protocol marker",
            "import importlib\nimportlib.import_module(n)\n": "uses importlib.import_module",
            "import inspect\ninspect.currentframe()\n": "uses inspect.currentframe",
            "def broken(:\n": "cannot be parsed",
        }
        for source, expected in samples.items():
            with self.subTest(source=source):
                result = findings(source.encode(), "pkg/mod.py")
                self.assertTrue(any(expected in item for item in result), result)

    def test_ordinary_code_is_not_reported(self):
        source = (b"import os\nimport sys\nimport json\nfrom pathlib import Path\n"
                  b"def f(path):\n    with open(path, encoding='utf-8') as h:\n        data = json.load(h)\n"
                  b"    return os.path.join(str(Path(path).parent), data['x']), sys.version_info\n"
                  b"getattr(json, 'dumps')\n")
        self.assertEqual(findings(source, "pkg/mod.py"), [])

    def test_only_changed_python_files_are_scanned(self):
        tree = {"a.py": b"import gc\n", "b.py": b"import gc\n", "c.txt": b"import gc\n"}
        self.assertEqual(candidate_findings(tree, ["a.py", "c.txt", "gone.py"]), ["a.py:1: imports gc"])


class GreenStageGuardTests(unittest.TestCase):
    def test_green_refuses_tampering_candidate_before_execution(self):
        import test_pipeline as tp
        from factory_pipeline import PipelineError

        h = tp.Harness()
        ex = tp.OfflineExecutor()
        tp.pl.authorize(h.ctx, h.auth, tp.NOW)
        tp.pl.tests(h.ctx, h.tester_output())
        tp.pl.red(h.ctx, ex)
        tp.pl.implement(h.ctx, h.dev(tp.GOOD + "\nimport os\n_stop = os._exit\n"))

        class Counting(tp.OfflineExecutor):
            calls = 0

            def acceptance(self, tree, tests, phase):
                Counting.calls += 1
                return super().acceptance(tree, tests, phase)

        with self.assertRaisesRegex(PipelineError, "evaluator-tampering"):
            tp.pl.green(h.ctx, Counting())
        self.assertEqual(Counting.calls, 0)


if __name__ == "__main__":
    unittest.main()
