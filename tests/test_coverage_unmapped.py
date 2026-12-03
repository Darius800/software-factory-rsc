"""FIX-20: source-less bytecode locations must not change coverage."""
import dis
import hashlib
import unittest
from unittest.mock import patch

from factory_exec.coverage_worker import prepare, measure


class UnmappedCoverageTests(unittest.TestCase):
    def test_unmapped_and_zero_locations_are_not_source_lines(self):
        source = b'def f(x):\n    "Documentation."\n    return x\n    x = 9\n'
        original = dis.findlinestarts

        def with_unmapped(code):
            yield from original(code)
            # Reproduce the documented CPython >=3.13 API on every runner.
            yield 1000000, None
            yield 1000002, 0

        with patch("factory_exec.coverage_worker.dis.findlinestarts", side_effect=with_unmapped):
            report = measure(source, "f", {"args": [7]})
        self.assertEqual(report["executable_lines"], [3, 4])
        self.assertEqual(report["covered_lines"], [3])
        self.assertEqual(report["response"], {"outcome": "return", "value": 7})
        self.assertEqual(report["source_sha256"], hashlib.sha256(source).hexdigest())

    def test_real_list_comprehension_prepares_and_traces(self):
        source = b"def f(x):\n    return [v for v in x]\n"
        self.assertEqual(prepare(source, "f")[2], [2])
        for argument in ([], [1, 2, 3]):
            with self.subTest(argument=argument):
                report = measure(source, "f", {"args": [argument]})
                self.assertEqual(report["executable_lines"], [2])
                self.assertEqual(report["covered_lines"], [2])
                self.assertEqual(report["response"], {"outcome": "return", "value": argument})

    def test_real_generator_expression_preserves_source_coverage(self):
        source = b"def f(x):\n    return sum(v for v in x)\n"
        self.assertEqual(prepare(source, "f")[2], [2])
        report = measure(source, "f", {"args": [[2, 3]]})
        self.assertEqual(report["executable_lines"], [2])
        self.assertEqual(report["covered_lines"], [2])
        self.assertEqual(report["response"], {"outcome": "return", "value": 5})

    def test_unmapped_locations_do_not_hide_unexecuted_branches(self):
        source = b"def f(x):\n    if x:\n        return [v for v in x]\n    return []\n"
        expected = [2, 3, 4]
        positive = measure(source, "f", {"args": [[7]]})
        negative = measure(source, "f", {"args": [[]]})
        self.assertEqual(positive["executable_lines"], expected)
        self.assertEqual(negative["executable_lines"], expected)
        self.assertEqual(positive["covered_lines"], [2, 3])
        self.assertEqual(negative["covered_lines"], [2, 4])
        self.assertEqual(positive["response"], {"outcome": "return", "value": [7]})
        self.assertEqual(negative["response"], {"outcome": "return", "value": []})


if __name__ == "__main__":
    unittest.main()
