import importlib.util
from pathlib import Path
import unittest
p=Path(__file__).resolve().parents[1]/"tools/ci_targeted.py"
s=importlib.util.spec_from_file_location("ci_targeted",p)
ci=importlib.util.module_from_spec(s);s.loader.exec_module(ci)
class SelectionTests(unittest.TestCase):
    def test_publisher_changes_focus_on_publisher(self):
        suites=ci.select(["factory_pipeline/publisher.py",".github/actions/factory-engine/MANIFEST.v1.sha256"])
        self.assertIn("test_git_publication",suites)
        self.assertNotIn("test_adapters",suites)
    def test_unknown_runtime_or_workflow_is_not_skipped(self):
        self.assertIsNone(ci.select(["factory_pipeline/new_unknown.py"]))
        self.assertIsNone(ci.select([".github/workflows/factory-stage.yml"]))
    def test_governance_keeps_relevant_suites(self):
        self.assertIn("test_governance",ci.select(["factory_governance/policy.py"]))
