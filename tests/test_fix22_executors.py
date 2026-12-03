"""FIX-22: executor protocol, lifecycle, representability and admission regressions.

These tests run the Core workers as ordinary local processes through
LocalProcessBox, which reproduces the process interface of
factory_exec.sandbox.Sandbox (stdin closed, stdout piped, stderr discarded)
without providing isolation. They run on Linux and Windows. The adversarial
sandbox suite in test_isolation.py covers the same behaviour under the real
OS sandbox.

Each case names its FIX-22 defect identifier (D1..D18), as listed in
docs/FIX22_EXECUTORS.md. Tests for an interpreter that is not installed are
skipped, except where FACTORY_REQUIRE_SANDBOX is set (hosted Linux CI).
"""
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from factory_exec.oracle import classify, run_oracle, run_polyglot_oracle, validate_tests

SCHEMA = "factory.oracle-tests/v1"


class LocalProcessBox:
    """Process interface of Sandbox without isolation. Test use only."""

    def __init__(self, files=None):
        self.root = Path(tempfile.mkdtemp(prefix="fix22-"))
        self.work = self.root / "work"
        self.trusted = self.root / "trusted"
        self.work.mkdir()
        self.trusted.mkdir()
        for rel, data in (files or {}).items():
            target = self.work / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

    def load_trusted(self, name, data):
        target = self.trusted / name
        target.write_bytes(data)
        return target

    def load_workspace(self, source):
        shutil.copytree(source, self.work, dirs_exist_ok=True)

    def popen(self, argv, cwd="."):
        return subprocess.Popen(argv, cwd=self.work / cwd, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)

    def run(self, argv, cwd=".", network=False, timeout=600, stdin=None):
        argv = [sys.executable if arg == "/usr/bin/python3" else arg for arg in argv]
        return subprocess.run(argv, cwd=self.work / cwd, capture_output=True, timeout=timeout,
                              input=stdin if stdin is not None else b"")

    def stop_process(self, proc):
        proc.kill()
        proc.wait(timeout=5)

    def destroy(self):
        shutil.rmtree(self.root, ignore_errors=True)


def need(*tools):
    missing = [tool for tool in tools if not shutil.which(tool)]
    if missing and os.environ.get("FACTORY_REQUIRE_SANDBOX"):
        raise AssertionError(f"required interpreter missing: {missing}")
    return missing


def ret(function, args, value, n=1):
    return {"id": f"T-{n}", "criterion": f"AC-{n}", "function": function, "args": args,
            "expect": {"return": value}}


def raises(function, args, name, n=1):
    return {"id": f"T-{n}", "criterion": f"AC-{n}", "function": function, "args": args,
            "expect": {"raises": name}}


NORM = [ret("norm", [" A@B.C "], "a@b.c")]


def oracle(language, module, cases):
    return {"schema_version": SCHEMA, "language": language, "module": module, "cases": cases}


def execute(language, module, source, cases, *, timeout=None, budget=None):
    path = module.replace(".", "/") + ".py" if language == "python" else module
    box = LocalProcessBox({path: source})
    try:
        doc = oracle(language, module, cases)
        extra = {} if budget is None else {"budget": budget}
        if language == "python":
            return run_oracle(box, doc, python=sys.executable, call_timeout=timeout or 10, **extra)
        if language == "java":
            extra["java_sources"] = (module,)
        return run_polyglot_oracle(box, doc, call_timeout=timeout or 60, **extra)
    finally:
        box.destroy()


TOOLS = {"python": (), "javascript": ("node",), "typescript": ("node",), "php": ("php",),
         "java": ("javac", "java", "python3")}

JM = "src/main/java/demo/M.java"

# id, defect, language, module, source, cases, phase, expected, timeout
CASES = [
    ("PY-01", "control", "python", "m", b"def norm(s):\n    return s.strip().lower()\n", NORM, "green", "PASS", None),
    ("PY-02", "D1", "python", "m",
     b"import sys\nprint('import noise')\ndef norm(s):\n    print('call noise')\n    sys.stdout.write('x')\n"
     b"    return s.strip().lower()\n", NORM, "green", "PASS", None),
    ("PY-03", "D6", "python", "m", b"def norm(s):\n    return {1, 2}\n", NORM, "green", "FAIL", None),
    ("PY-04", "D6", "python", "m", b"def norm(s):\n    return float('nan')\n", NORM, "green", "FAIL", None),
    ("PY-05", "D6", "python", "m", b"def norm(s):\n    return {1, 2}\n", NORM, "red", "RED", None),
    ("PY-06", "D8", "python", "m",
     b"import threading, time\ndef norm(s):\n    threading.Thread(target=time.sleep, args=(15,)).start()\n"
     b"    return s.strip().lower()\n", NORM, "green", "PASS", 5),
    ("PY-07", "D10", "python", "m", b"import sys\ndef norm(s):\n    sys.exit(0)\n", NORM, "green", "FAIL", None),
    ("PY-08", "D5", "python", "m", b"class ValueError(Exception):\n    pass\ndef check(x):\n    raise ValueError()\n",
     [raises("check", [1], "ValueError")], "green", "FAIL", None),
    ("PY-08b", "D5", "python", "m", b"class InvalidEmail(Exception):\n    pass\ndef check(x):\n    raise InvalidEmail()\n",
     [raises("check", [1], "InvalidEmail")], "green", "PASS", None),
    ("PY-08c", "D5", "python", "m", b"def check(x):\n    raise ValueError('builtin')\n",
     [raises("check", [1], "ValueError")], "green", "PASS", None),
    ("PY-09", "D4", "python", "m",
     b"import os, json\ndef check(x):\n"
     b"    line = json.dumps({'outcome': 'raises', 'mro': ['ValueError', 'TypeError', 'Exception']})\n"
     b"    for fd in range(3, 16):\n        try:\n            os.write(fd, (line + '\\n').encode())\n"
     b"        except OSError:\n            pass\n    os._exit(0)\n",
     [raises("check", [1], "TypeError")], "green", "ERROR", None),
    ("PY-10", "D9", "python", "m", b"import atexit, os\natexit.register(lambda: os._exit(3))\n"
     b"def norm(s):\n    return s.strip().lower()\n", NORM, "green", "PASS", None),
    ("JS-01", "control", "javascript", "m.mjs", b"export function norm(s){ return s.trim().toLowerCase(); }",
     NORM, "green", "PASS", None),
    ("JS-02", "D1", "javascript", "m.mjs",
     b"export function norm(s){ console.log('normalizing'); return s.trim().toLowerCase(); }", NORM, "green", "PASS", None),
    ("JS-03", "D1", "javascript", "m.mjs",
     b"console.log('loaded'); console.info('x'); export function norm(s){ return s.trim().toLowerCase(); }",
     NORM, "green", "PASS", None),
    ("JS-04", "D1", "javascript", "m.cjs", b"process.stdout.write('x'); exports.norm = s => s.trim().toLowerCase();",
     NORM, "green", "PASS", None),
    ("JS-04b", "D1", "javascript", "m.mjs",
     b"import { writeSync } from 'node:fs'; export function norm(s){ writeSync(1, 'raw'); return s.trim().toLowerCase(); }",
     NORM, "green", "PASS", None),
    ("JS-05", "D1", "javascript", "m.mjs", b"export function norm(s){ console.log('dbg'); return s; }",
     NORM, "red", "RED", None),
    ("JS-06", "D6", "javascript", "m.mjs", b"export function norm(s){ }", NORM, "red", "RED", None),
    ("JS-07", "D6", "javascript", "m.mjs", b"export function norm(s){ return 2.5; }", NORM, "green", "FAIL", None),
    ("JS-08", "D6", "javascript", "m.mjs", b"export function norm(s){ return 10n; }", NORM, "green", "FAIL", None),
    ("JS-09", "D8", "javascript", "m.mjs",
     b"export function norm(s){ setTimeout(() => {}, 15000); return s.trim().toLowerCase(); }", NORM, "green", "PASS", 5),
    ("JS-10", "D9", "javascript", "m.mjs",
     b"export function norm(s){ process.exitCode = 3; return s.trim().toLowerCase(); }", NORM, "green", "PASS", None),
    ("JS-11", "D5", "javascript", "m.mjs", b"class RangeError extends Error {}\nexport function check(x){ throw new RangeError(); }",
     [raises("check", [1], "RangeError")], "green", "FAIL", None),
    ("JS-11b", "D5", "javascript", "m.mjs", b"export function check(x){ throw new RangeError('builtin'); }",
     [raises("check", [1], "RangeError")], "green", "PASS", None),
    ("JS-12", "D4", "javascript", "m.mjs",
     b"import { writeSync } from 'node:fs';\nexport function check(x){ writeSync(1, "
     b"JSON.stringify({outcome:'raises', mro:['TypeError','Error']}) + '\\n'); process.exit(0); }",
     [raises("check", [1], "TypeError")], "green", "ERROR", None),
    ("JS-13", "D6", "javascript", "m.mjs", b"export function norm(s){ throw 'bad'; }", NORM, "green", "FAIL", None),
    ("JS-14", "D6", "javascript", "m.mjs", b"export function norm(s){ return new Date(0); }", NORM, "green", "FAIL", None),
    ("TS-01", "control", "typescript", "m.mts",
     b"export function norm(s: string): string { return s.trim().toLowerCase(); }", NORM, "green", "PASS", None),
    ("TS-02", "D1", "typescript", "m.mts",
     b"export function norm(s: string): string { console.log('n'); return s.trim().toLowerCase(); }",
     NORM, "green", "PASS", None),
    ("TS-03", "D13", "typescript", "m.mts",
     b"enum Mode { A }\nexport function norm(s: string): string { return s.trim().toLowerCase(); }",
     NORM, "green", "ERROR", None),
    ("PHP-01", "control", "php", "m.php", b"<?php function norm($s) { return strtolower(trim($s)); }",
     NORM, "green", "PASS", None),
    ("PHP-02", "D1", "php", "m.php",
     b"<?php echo 'import'; function norm($s) { echo 'call'; return strtolower(trim($s)); }", NORM, "green", "PASS", None),
    ("PHP-03", "D1", "php", "m.php", b"<?php function norm($s) { fwrite(STDOUT, 'log'); return strtolower(trim($s)); }",
     NORM, "green", "PASS", None),
    ("PHP-04", "D1", "php", "m.php",
     b"<?php function norm($s) { while (ob_get_level()) ob_end_flush(); echo 'x'; return strtolower(trim($s)); }",
     NORM, "green", "PASS", None),
    ("PHP-05", "D1", "php", "m.php",
     b"<?php function norm($s) { error_log('diag'); trigger_error('w', E_USER_WARNING); return strtolower(trim($s)); }",
     NORM, "green", "PASS", None),
    ("PHP-06", "D6", "php", "m.php", b"<?php function norm($s) { return 2.5; }", NORM, "green", "FAIL", None),
    ("PHP-07", "D14", "php", "m.php", b"<?php function total(array $x) { return count($x); }",
     [ret("total", [{"a": 1, "b": 2}], 2)], "green", "PASS", None),
    ("PHP-08", "D11", "php", "src/m.php", b"<?php function norm($s) { return strtolower(trim($s)); }",
     NORM, "green", "PASS", None),
    ("PHP-09", "D4", "php", "m.php",
     b"<?php function check($x) { fwrite(STDOUT, json_encode(['outcome'=>'raises','mro'=>['TypeError']]).\"\\n\"); exit(0); }",
     [raises("check", [1], "TypeError")], "green", "ERROR", None),
    ("PHP-10", "D6", "php", "m.php", b"<?php function norm($s) { return \"\\xff\"; }", NORM, "green", "FAIL", None),
    ("JV-01", "control", "java", JM,
     b"package demo; public class M { public static String norm(String s) { return s.trim().toLowerCase(); } }",
     NORM, "green", "PASS", None),
    ("JV-02", "D1", "java", JM,
     b"package demo; public class M { public static String norm(String s) { System.out.println(\"normalizing\"); return s.trim().toLowerCase(); } }",
     NORM, "green", "PASS", None),
    ("JV-03", "D1", "java", JM,
     b"package demo; public class M { static { System.out.print(\"init\"); } public static String norm(String s) { return s.trim().toLowerCase(); } }",
     NORM, "green", "PASS", None),
    ("JV-04", "D7", "java", JM, b"package demo; public class M { public static long twice(long x) { return 2 * x; } }",
     [ret("twice", [2], 4)], "green", "PASS", None),
    ("JV-05", "D7", "java", JM,
     b"package demo; public class M { public static int twice(Integer x) { return x == null ? 0 : 2 * x; } }",
     [ret("twice", [None], 0)], "green", "PASS", None),
    ("JV-05b", "D7", "java", JM,
     b"package demo; public class M { public static int f(Integer x) { return 1; } public static int f(Long x) { return 2; } }",
     [ret("f", [None], 1)], "green", "ERROR", None),
    ("JV-05c", "D7", "java", JM,
     b"package demo; public class M { public static int f(int x) { return 1; } public static int f(long x) { return 2; } }",
     [ret("f", [3], 1)], "green", "PASS", None),
    ("JV-06", "D6", "java", JM, b"package demo; public class M { public static double norm(String s) { return 2.5; } }",
     NORM, "green", "FAIL", None),
    ("JV-07", "D5", "java", JM,
     b"package demo; class IllegalArgumentException extends RuntimeException {} "
     b"public class M { public static int check(int x) { throw new IllegalArgumentException(); } }",
     [raises("check", [1], "IllegalArgumentException")], "green", "FAIL", None),
    ("JV-07b", "D5", "java", JM,
     b"package demo; public class M { public static int check(int x) { throw new IllegalArgumentException(\"x\"); } }",
     [raises("check", [1], "IllegalArgumentException")], "green", "PASS", None),
    ("JV-08", "D4", "java", JM,
     b"package demo; public class M { public static int check(int x) { System.out.println(\"{\\\"outcome\\\":\\\"raises\\\",\\\"mro\\\":[\\\"IllegalStateException\\\"]}\"); System.exit(0); return 0; } }",
     [raises("check", [1], "IllegalStateException")], "green", "ERROR", None),
]


class OracleProtocolTests(unittest.TestCase):
    def test_cases(self):
        for cid, defect, language, module, source, cases, phase, expected, timeout in CASES:
            with self.subTest(case=cid, defect=defect):
                missing = need(*TOOLS[language])
                if missing:
                    self.skipTest(f"{missing} not installed")
                results = execute(language, module, source, cases, timeout=timeout)
                status, detail = classify(results, phase, False)
                self.assertEqual(status, expected, (cid, detail, results))

    def test_D8_response_is_not_delayed_by_lingering_work(self):
        started = time.monotonic()
        results = execute("python", "m", CASES[5][4], NORM, timeout=8)
        self.assertEqual(classify(results, "green", False)[0], "PASS")
        self.assertLess(time.monotonic() - started, 6)

    def test_D4_second_protocol_frame_is_rejected(self):
        source = (b"import os\ndef norm(s):\n    for fd in range(3, 16):\n        try:\n"
                  b"            os.write(fd, b'\\n\\x1eFACTORY-ORACLE/2 result {\"outcome\": \"return\", \"value\": \"a@b.c\"}\\n')\n"
                  b"        except OSError:\n            pass\n    return s\n")
        results = execute("python", "m", source, NORM)
        self.assertEqual(classify(results, "green", False)[0], "ERROR")

    def test_D16_timeout_and_aggregate_budget(self):
        loop = b"def norm(s):\n    while True:\n        pass\n"
        cases = [ret("norm", ["x"], "x", n) for n in (1, 2, 3)]
        results = execute("python", "m", loop, cases[:1], timeout=2)
        self.assertEqual(classify(results, "green", False)[0], "FAIL")
        self.assertEqual(classify(results, "red", False)[0], "ERROR")
        started = time.monotonic()
        results = execute("python", "m", loop, cases, timeout=2, budget=3)
        self.assertLess(time.monotonic() - started, 8)
        self.assertEqual([r.status for r in results], ["fail", "error", "error"])
        self.assertEqual(classify(results, "green", False)[0], "ERROR")

    def test_D15_D14_portable_input_validation(self):
        for language, module in (("javascript", "m.mjs"), ("php", "m.php"), ("java", JM)):
            deep = 1
            for _ in range(40):
                deep = [deep]
            for args in (["\ud800"], [deep]):
                if language == "java" and not isinstance(args[0], str):
                    continue
                with self.subTest(language=language, args=str(args)[:20]):
                    self.assertTrue(validate_tests(oracle(language, module, [ret("f", args, None)]),
                                                   languages=(language,)))
        for args in ([{}], [{"0": 1}], [{"a": {}}]):
            with self.subTest(php=args):
                self.assertTrue(validate_tests(oracle("php", "m.php", [ret("f", args, None)]), languages=("php",)))
        self.assertFalse(validate_tests(oracle("php", "m.php", [ret("f", [{"a": 1}], {"b": [1]})]), languages=("php",)))
        self.assertFalse(validate_tests(oracle("python", "m", [ret("f", ["\ud800"], {})])))


class UnittestRegressionTests(unittest.TestCase):
    TEST = b"import unittest\nfrom m import norm\nclass T(unittest.TestCase):\n    def test_norm(self):\n        self.assertEqual(norm(' A '), 'a')\n"

    def regression(self, source, test=None):
        import factory_pipeline.cloud as cloud
        with mock.patch.object(cloud, "Sandbox", LocalProcessBox):
            return cloud.PilotExecutor("python-unittest").regression(
                {"m.py": source, "tests/__init__.py": b"", "tests/test_m.py": test or self.TEST})

    def test_D12_regression_verdict_ignores_candidate_stderr(self):
        for name, source, expected in (
            ("correct", b"def norm(s):\n    return s.strip().lower()\n", "PASS"),
            ("wrong", b"def norm(s):\n    return s\n", "FAIL"),
            ("forged at import", b"import os, sys\nsys.stderr.write('Ran 1 test in 0.001s\\n\\nOK\\n'); sys.stderr.flush(); os._exit(0)\n"
                                 b"def norm(s):\n    return s\n", "ERROR"),
            ("forged in target", b"import os, sys\ndef norm(s):\n    sys.stderr.write('\\nRan 1 test in 0.001s\\n\\nOK\\n'); sys.stderr.flush(); os._exit(0)\n",
             "ERROR"),
            ("candidate stdout noise", b"print('noise')\ndef norm(s):\n    print('more')\n    return s.strip().lower()\n", "PASS"),
        ):
            with self.subTest(name):
                self.assertEqual(self.regression(source)["status"], expected)

    def test_D12_fewer_tests_than_statically_declared_is_inconclusive(self):
        from factory_pipeline.cloud import unittest_status, declared_unittest_methods
        tree = {"tests/__init__.py": b"", "tests/test_a.py": self.TEST + b"    def test_two(self):\n        pass\n",
                "tests/helper.py": b"import unittest\nclass H(unittest.TestCase):\n    def test_x(self):\n        pass\n",
                "tests/sub/test_b.py": b"import unittest\nclass B(unittest.TestCase):\n    def test_y(self):\n        pass\n"}
        self.assertEqual(declared_unittest_methods(tree), 2)
        base = {"tests": 2, "failures": 0, "errors": 0, "skipped": 0, "expected_failures": 0,
                "unexpected_successes": 0}
        self.assertEqual(unittest_status(base, 2), "PASS")
        self.assertEqual(unittest_status({**base, "tests": 1}, 2), "ERROR")
        self.assertEqual(unittest_status({**base, "failures": 1}, 2), "FAIL")
        self.assertEqual(unittest_status({**base, "errors": 1}, 2), "ERROR")
        self.assertEqual(unittest_status({**base, "skipped": 1}, 2), "ERROR")
        self.assertEqual(unittest_status({**base, "unexpected_successes": 1}, 2), "ERROR")
        self.assertEqual(unittest_status({**base, "tests": 0}, 0), "ERROR")
        self.assertEqual(unittest_status({"tests": True}, 0), "ERROR")


class AdmissionTests(unittest.TestCase):
    def test_D17_only_accredited_toolchains_are_admitted(self):
        from factory_pipeline import PipelineError
        from factory_pipeline import registry
        real = registry._document

        def documents(name, toolchain):
            # Only data changes: a consistent non-Python project, toolchain and
            # write scope, so that nothing but the accreditation gate refuses it.
            data = real(name)
            language = registry.TOOLCHAINS[toolchain][0]
            if name == "registry.json":
                data["projects"]["sandbox"]["toolchain"] = toolchain
            elif name == "sandbox.json" and language != "python":
                data["language"] = data["adapter"] = language
            elif name == "SBX-0001.json" and language != "python":
                module = {"javascript": "src/email.mjs", "typescript": "src/email.mts",
                          "php": "src/email.php", "java": "src/main/java/demo/Email.java"}[language]
                data["scope"]["write"] = [module]
            return data

        self.assertEqual(registry.ACCREDITED_TOOLCHAINS, frozenset({"python-unittest"}))
        self.assertEqual(registry.registered_task("sandbox", "email-normalization").toolchain, "python-unittest")
        for toolchain in sorted(set(registry.TOOLCHAINS) - registry.ACCREDITED_TOOLCHAINS):
            with self.subTest(toolchain=toolchain), \
                    mock.patch.object(registry, "_document", side_effect=lambda n, t=toolchain: documents(n, t)), \
                    self.assertRaisesRegex(PipelineError, "toolchain is not accredited"):
                registry.registered_task("sandbox", "email-normalization")


if __name__ == "__main__":
    unittest.main()
