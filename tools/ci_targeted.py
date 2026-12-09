"""Select changed-component regression tests. Unknown runtime edits fail closed to full offline tests."""
import argparse
import subprocess
import sys
import unittest

ALWAYS = ("test_integrity", "test_caller_template")
MAP = {
    "factory_pipeline/publisher.py": ("test_git_publication", "test_pipeline.EndToEndTests.test_publisher_rejects_changed_refs_and_verifies_objects_before_writing"),
    "factory_pipeline/git_publication.py": ("test_git_publication", "test_pipeline.EndToEndTests.test_publisher_rejects_changed_refs_and_verifies_objects_before_writing"),
    "factory_pipeline/scheduler.py": ("test_scheduler", "test_continuation", "test_batch_live_spec"),
    "factory_pipeline/registry.py": ("test_registered_factory", "test_execution_profiles", "test_validation_contract"),
    "factory_pipeline/providers.py": ("test_registered_factory", "test_operational_budget", "test_auditor_receipt_contract"),
    "factory_pipeline/cloud.py": ("test_registered_factory", "test_ops02_project_context", "test_continuation", "test_batch_live_spec", "test_route_paths", "test_operational_budget"),
    "tools/rsc_onboard.py": ("test_rsc_onboard", "test_registered_factory", "test_scheduler", "test_delegation"),
    "tools/ci_targeted.py": ("test_ci_targeted",),
    ".github/workflows/ci.yml": ("test_ci_targeted",),
    ".github/workflows/engine-full.yml": ("test_ci_targeted",),
}
PREFIX = {
    "factory_state/": ("test_state", "test_ledger_git_read", "test_delegation", "test_recovery", "test_operational_budget", "test_ceac_incidents"),
    "factory_governance/": ("test_governance", "test_delegation", "test_execution_profiles", "test_validation_contract", "test_ceac_incidents"),
    "factory_security/": ("test_security", "test_isolation"),
    "factory_exec/": ("test_isolation", "test_adapters", "test_fix22_executors", "test_execution_profiles", "test_validation_contract"),
    "factory_adapters/": ("test_adapters", "test_execution_profiles", "test_fix22_executors"),
    "docs/templates/": ("test_caller_template", "test_rsc_onboard"),
}

def select(paths):
    names=set(ALWAYS)
    for path in paths:
        if path in MAP:
            names.update(MAP[path]); continue
        if path.startswith("tests/test_") and path.endswith(".py") and "/" not in path[len("tests/"):]:
            # Deletion of a test fails rather than silently dropping the suite.
            names.add(path[len("tests/"):-3])
            continue
        matches=[v for prefix,v in PREFIX.items() if path.startswith(prefix)]
        if matches:
            for modules in matches: names.update(modules)
            continue
        if path==".github/actions/factory-engine/MANIFEST.v1.sha256" or path.startswith("docs/") or path in ("README.md", "LICENSE"):
            continue
        # Any unclassified runtime/workflow/fixture edit requires wider coverage.
        return None
    return sorted(names)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base",required=True); p.add_argument("--head",required=True)
    a=p.parse_args()
    import re
    if not all(re.fullmatch(r"[0-9a-f]{40}",s) for s in (a.base,a.head)): raise ValueError("full SHA required")
    raw=subprocess.check_output(["git","diff","--no-renames","--name-only","-z",a.base,a.head])
    paths=[s.decode() for s in raw.split(b"\0") if s]
    names=select(paths)
    sys.path.insert(0,"tests")
    if names is None:
        print("Unclassified change: running full offline suite",flush=True)
        suite=unittest.defaultTestLoader.discover("tests")
    else:
        print("Targeted suites: "+", ".join(names),flush=True)
        suite=unittest.defaultTestLoader.loadTestsFromNames(names)
    if suite.countTestCases()==0: raise SystemExit("No tests selected")
    raise SystemExit(0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1)

if __name__=="__main__": main()
