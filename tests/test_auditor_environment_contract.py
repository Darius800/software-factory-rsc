"""Contract: the Auditor accreditation job runs only in its protected environment.

The OpenCode Go key is an environment secret of `auditor-accreditation`
(owner as required reviewer, no admin bypass, `main` only). These checks read
the workflow text, so they need no network, secret or provider call.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/factory-provider-accreditation.yml"
OWNER_GUARD = ("    if: github.actor == github.repository_owner && github.triggering_actor == "
               "github.repository_owner && github.ref == 'refs/heads/main'")


def jobs(text):
    body = text.split("\njobs:\n", 1)[1]
    blocks, name = {}, None
    for line in body.splitlines():
        match = re.fullmatch(r"  ([A-Za-z0-9_-]+):", line)
        if match:
            name = match.group(1)
            blocks[name] = []
        elif name and (line.startswith("    ") or not line.strip()):
            blocks[name].append(line)
        elif line.strip():
            name = None
    return {key: "\n".join(lines) for key, lines in blocks.items()}


class AuditorEnvironmentContractTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")
        self.jobs = jobs(self.text)

    def test_only_job_is_bound_to_the_protected_environment(self):
        self.assertEqual(list(self.jobs), ["opencode-go"])
        job = self.jobs["opencode-go"]
        self.assertEqual(re.findall(r"(?m)^    environment:.*$", job), ["    environment: auditor-accreditation"])
        self.assertNotIn("environment:\n      name:", job)
        self.assertEqual(self.text.count("environment:"), 1)

    def test_owner_and_branch_guard_is_unchanged(self):
        self.assertEqual(re.findall(r"(?m)^    if:.*$", self.jobs["opencode-go"]), [OWNER_GUARD])

    def test_trigger_and_token_permissions_stay_minimal(self):
        trigger = self.text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertEqual(re.findall(r"(?m)^  ([a-z_]+):", trigger), ["workflow_dispatch"])
        self.assertIn("\npermissions: {}\n", self.text)
        permissions = self.jobs["opencode-go"].split("    permissions:\n", 1)[1].split("\n    steps:", 1)[0]
        self.assertEqual(permissions.strip().splitlines(), ["contents: read"])
        for forbidden in ("pull_request_target", "secrets: inherit", "workflow_run", "id-token"):
            self.assertNotIn(forbidden, self.text)

    def test_opencode_key_is_the_only_secret_and_only_in_that_job(self):
        references = re.findall(r"secrets\.([A-Za-z0-9_]+)", self.text)
        self.assertEqual(references, ["OPENCODE_API_KEY", "OPENCODE_API_KEY"])
        self.assertEqual(self.jobs["opencode-go"].count("${{ secrets.OPENCODE_API_KEY }}"), 2)
        self.assertNotIn("secrets.", self.text.split("\njobs:\n", 1)[0])

    def test_contract_rejects_an_unbound_or_widened_job(self):
        unbound = self.text.replace("    environment: auditor-accreditation\n", "")
        self.assertEqual(re.findall(r"(?m)^    environment:.*$", jobs(unbound)["opencode-go"]), [])
        widened = self.text.replace("refs/heads/main'", "refs/heads/dev'")
        self.assertNotEqual(re.findall(r"(?m)^    if:.*$", jobs(widened)["opencode-go"]), [OWNER_GUARD])


if __name__ == "__main__":
    unittest.main()
