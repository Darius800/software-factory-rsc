import hashlib
import io
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
COMPONENT = REPO_ROOT / ".github" / "actions" / "factory-core"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "secure-portability.yml"
SHA = "0123456789abcdef0123456789abcdef01234567"
GOOD_PATH = f"/home/runner/work/_actions/example-owner/software-factory/{SHA}/.github/actions/factory-core"
sys.dont_write_bytecode = True
sys.path.insert(0, str(COMPONENT))

from factory_core import integrity, probe  # noqa: E402


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / "c"
        shutil.copytree(COMPONENT, self.root, ignore=shutil.ignore_patterns("__pycache__"))
        self.trusted = digest(self.root / integrity.MANIFEST_NAME)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def reject(self, expected=None):
        with self.assertRaises(integrity.IntegrityError):
            integrity.verify(self.root, expected or self.trusted)

    def test_committed_manifest_is_current(self):
        self.assertEqual(
            integrity.build_manifest(COMPONENT),
            (COMPONENT / integrity.MANIFEST_NAME).read_text(encoding="utf-8"),
        )

    def test_pristine_copy_verifies(self):
        self.assertGreaterEqual(integrity.verify(self.root, self.trusted), 4)

    def test_modified_file_rejected(self):
        with (self.root / "factory_core" / "probe.py").open("a") as fh:
            fh.write("\n# tampered\n")
        self.reject()

    def test_regenerated_manifest_rejected_by_trusted_digest(self):
        with (self.root / "factory_core" / "probe.py").open("a") as fh:
            fh.write("\n# tampered\n")
        (self.root / integrity.MANIFEST_NAME).write_text(integrity.build_manifest(self.root))
        self.reject()

    def test_unlisted_file_rejected(self):
        (self.root / "factory_core" / "extra.py").write_text("print(1)\n")
        self.reject()

    def test_planted_bytecode_rejected(self):
        cache = self.root / "factory_core" / "__pycache__"
        cache.mkdir()
        (cache / "probe.cpython-312.pyc").write_bytes(b"bytecode")
        self.reject()

    def test_missing_file_rejected(self):
        (self.root / "factory_core" / "__init__.py").unlink()
        self.reject()

    def test_wrong_or_malformed_reference_rejected(self):
        self.reject("0" * 64)
        self.reject("not-a-digest")

    def test_path_traversal_entry_rejected(self):
        with self.assertRaises(integrity.IntegrityError):
            integrity._parse("0" * 64 + "  ../escape.py\n")

    def test_cli_exit_codes(self):
        self.assertEqual(integrity.main(["verify", str(self.root), self.trusted]), 0)
        self.assertEqual(integrity.main(["verify", str(self.root), "0" * 64]), 1)
        self.assertEqual(integrity.main([]), 2)

    def test_probe_output(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(probe.main(), 0)
        self.assertTrue(buf.getvalue().startswith("FACTORY_CORE_MODULE_OK"))


class LocationTests(unittest.TestCase):
    def test_authorized_location_accepted(self):
        integrity.verify_location(GOOD_PATH, "example-owner/software-factory", SHA)

    def test_windows_separators_accepted(self):
        integrity.verify_location(GOOD_PATH.replace("/", "\\"), "example-owner/software-factory", SHA)

    def test_rejections(self):
        bad = [
            (GOOD_PATH, "example-owner/software-factory", "a" * 40),        # other sha
            (GOOD_PATH, "example-owner/software-factory", SHA[:7]),          # short sha
            (GOOD_PATH, "example-owner/software-factory", "main"),           # branch ref
            (GOOD_PATH, "Evil/software-factory", SHA),                   # other owner
            (GOOD_PATH, "not-a-repo", SHA),                              # malformed repo
            (GOOD_PATH.replace("/_actions/", "/x/"), "example-owner/software-factory", SHA),
            (GOOD_PATH.replace(SHA, "main"), "example-owner/software-factory", SHA),
            ("", "example-owner/software-factory", SHA),
        ]
        for args in bad:
            with self.subTest(args=args), self.assertRaises(integrity.IntegrityError):
                integrity.verify_location(*args)

    def test_location_cli_exit_codes(self):
        self.assertEqual(integrity.main(["location", GOOD_PATH, "example-owner/software-factory", SHA]), 0)
        self.assertEqual(integrity.main(["location", GOOD_PATH, "example-owner/software-factory", "b" * 40]), 1)


class RegressionTests(unittest.TestCase):
    """Guards for defects fixed in FACTORY-CORE-03B."""

    def test_workflow_uses_documented_job_identity_context(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("github.job_workflow_sha", text)
        for prop in ("job.workflow_sha", "job.workflow_repository", "job.workflow_file_path"):
            self.assertEqual(text.count("${{ " + prop + " }}"), 2, prop)
        self.assertEqual(text.count('test "$WF_REPO" = "example-owner/software-factory"'), 2)
        self.assertEqual(text.count('test "$WF_PATH" = ".github/workflows/secure-portability.yml"'), 2)
        self.assertEqual(text.count("missing identity property"), 2)

    def test_permissions_never_grant_write(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"^\s+[a-z-]+:\s*write\s*$", text, re.M))
        self.assertIn("      contents: read\n", text)
        self.assertIn("persist-credentials: false", text)

    def test_manifest_uses_lf_bytes_on_every_platform(self):
        self.assertNotIn(b"\r", (COMPONENT / integrity.MANIFEST_NAME).read_bytes())
        out = subprocess.run(
            [sys.executable, "-B", "-E", "-s", str(COMPONENT / "factory_core" / "integrity.py"),
             "build", str(COMPONENT)],
            check=True, capture_output=True,
        ).stdout
        self.assertNotIn(b"\r", out)
        self.assertEqual(out, (COMPONENT / integrity.MANIFEST_NAME).read_bytes())

    def test_action_negative_tests_cannot_be_skipped(self):
        text = (COMPONENT / "action.yml").read_text(encoding="utf-8")
        self.assertNotIn("negative-test", text)
        self.assertNotIn("if:", text)
        for out in ("LOCATION_OK", "INTEGRITY_OK", "MODULE_OK", "NEGATIVE_TESTS_OK"):
            self.assertIn(f'= {out}', text)
        self.assertEqual(text.count("result=FACTORY_CORE_OK"), 1)


if __name__ == "__main__":
    unittest.main()
