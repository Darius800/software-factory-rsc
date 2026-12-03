"""Run unittest and write a JUnit XML report: python -m factory_adapters.unittest_junit REPORT [TARGET ...]

TARGET is a test file path (tests/test_x.py) or a dotted module. Without
targets, standard discovery runs from the current directory. Import and
collection failures are reported as errors, never as failures.
"""

import sys
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


class _Result(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.records = []
        self._start = 0.0

    def startTest(self, test):
        self._start = time.monotonic()
        super().startTest(test)

    def _add(self, test, status, message=""):
        self.records.append((test.id(), status, message, time.monotonic() - self._start))

    def addSuccess(self, test):
        super().addSuccess(test)
        self._add(test, "pass")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._add(test, "fail", str(err[1])[:500])

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            status = "fail" if issubclass(err[0], test.failureException) else "error"
            self._add(subtest, status, str(err[1])[:500])

    def addError(self, test, err):
        super().addError(test, err)
        self._add(test, "error", f"{err[0].__name__}: {str(err[1])[:500]}")

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._add(test, "skip", reason)

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self._add(test, "pass")

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self._add(test, "fail", "unexpected success")


def _suite(targets: list[str]) -> unittest.TestSuite:
    loader = unittest.TestLoader()
    if not targets:
        return loader.discover(".", pattern="test*.py", top_level_dir=".")
    suite = unittest.TestSuite()
    for t in targets:
        name = t[:-3].replace("/", ".") if t.endswith(".py") else t
        suite.addTests(loader.loadTestsFromName(name))
    return suite


def main(argv: list[str]) -> int:
    report, targets = Path(argv[0]), argv[1:]
    sys.path.insert(0, ".")
    result = _Result()
    try:
        _suite(targets).run(result)
    except Exception as exc:          # import of a named target failed
        result.records.append(("<collection>", "error", f"{type(exc).__name__}: {exc}"[:500], 0.0))
    root = ET.Element("testsuite", name="unittest", tests=str(len(result.records)))
    for name, status, message, duration in result.records:
        cls, _, meth = name.rpartition(".")
        tc = ET.SubElement(root, "testcase", classname=cls, name=meth or name, time=f"{duration:.3f}")
        if status in ("fail", "error"):
            ET.SubElement(tc, "failure" if status == "fail" else "error", message=message)
        elif status == "skip":
            ET.SubElement(tc, "skipped", message=message)
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_bytes(ET.tostring(root, encoding="utf-8", xml_declaration=True))
    # Keep unittest's own aggregate state authoritative too: subTest failures
    # are tracked by TestResult even if a future adapter change omits a record.
    bad = not result.wasSuccessful() or any(s in ("fail", "error") for _, s, _, _ in result.records)
    return 1 if bad else (0 if result.records else 5)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
