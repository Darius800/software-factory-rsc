"""Contract: the recorded Auditor accreditation receipt is well formed and bound.

Offline only. The live provenance check (owner dispatch on main, attempt 1,
successful four-case step) is `cloud._accredited`; these checks pin the shape
it relies on and the model registered for the Auditor role.
"""

import re
import unittest
from pathlib import Path

from factory_governance.canonical import load_strict
from factory_pipeline.registry import registered_task

ROOT = Path(__file__).resolve().parents[1]


class AuditorReceiptContractTests(unittest.TestCase):
    def setUp(self):
        self.receipt = load_strict((ROOT / "docs/pilot/auditor-accreditation.json").read_bytes())

    def test_receipt_has_exact_keys_and_types(self):
        self.assertEqual(set(self.receipt), {"model", "head_sha", "run", "job"})
        self.assertRegex(self.receipt["head_sha"], r"^[0-9a-f]{40}$")
        for key in ("run", "job"):
            self.assertIs(type(self.receipt[key]), int)
            self.assertGreater(self.receipt[key], 1)

    def test_receipt_model_is_the_registered_auditor(self):
        project = registered_task("sandbox", "email-normalization").project
        auditor = next(role["model"] for role in project["agents"] if role["role"] == "auditor")
        self.assertEqual(self.receipt["model"], auditor)

    def test_receipt_is_not_the_shipped_placeholder(self):
        self.assertFalse(re.fullmatch(r"(fedcba9876543210){2}fedcba98", self.receipt["head_sha"]))
        self.assertNotEqual((self.receipt["run"], self.receipt["job"]), (1, 2))


if __name__ == "__main__":
    unittest.main()
