"""Tests for factory_security.

Unit tests cover policy, decision, exceptions, baseline, installer verification
and suppression neutralization. RealScannerTests run the pinned binaries from
FACTORY_SECURITY_BIN against vulnerable and safe trees built at test time.
Locally a missing or host-blocked binary is a SKIP with its reason; CI sets
FACTORY_REQUIRE_ALL_SCANNERS=1, which turns any such skip into a failure.
"""

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from factory_governance.evidence import EVIDENCE_SCHEMA  # noqa: E402
from factory_governance.schema import validate  # noqa: E402
from factory_security import SecurityError  # noqa: E402
from factory_security import scan as security_scan  # noqa: E402
from factory_security import tools  # noqa: E402
from factory_security.scan import (  # noqa: E402
    POLICY, SCANNERS, Finding, ToolResult, applicability, decide, evidence_records, load_exceptions,
    parse_actionlint, parse_gitleaks, parse_osv, parse_semgrep, parse_shellcheck, parse_zizmor, private_copy, scan,
)
from security_fixtures import build_safe, build_vulnerable  # noqa: E402

BIN = os.environ.get("FACTORY_SECURITY_BIN")
REQUIRE_ALL = os.environ.get("FACTORY_REQUIRE_ALL_SCANNERS") == "1"
CTX = {"spec_id": "GEN-0001", "spec_digest": "sha256:" + "a" * 64, "base_sha": "0" * 40, "candidate_sha": "1" * 40,
       "executor_identity": "factory-executor", "run": {"id": "1", "attempt": 1, "job": "security"},
       "produced_at": "2026-11-27T12:00:00Z"}


def result(tool, status="PASS", findings=()):
    r = ToolResult(tool, "x", status, 0 if status == "PASS" else 1, "", 0.0, list(findings))
    for f in r.findings:
        f.compute_fingerprint()
    return r


def all_pass(**over):
    return [over.get(t, result(t)) for t in SCANNERS]


class DecisionTests(unittest.TestCase):
    def test_all_clean_is_pass(self):
        self.assertEqual(decide(all_pass(), "standard")["verdict"], "PASS")

    def test_error_or_skipped_mandatory_scanner_never_passes(self):
        for status in ("ERROR", "SKIPPED"):
            for tool in SCANNERS:
                with self.subTest(tool=tool, status=status):
                    d = decide(all_pass(**{tool: result(tool, status)}), "critical")
                    self.assertEqual(d["verdict"], "ERROR")
        d = decide([result(t) for t in SCANNERS if t != "zizmor"], "standard")
        self.assertEqual((d["verdict"], d["reasons"]), ("ERROR", ["zizmor: not run"]))

    def test_not_applicable_is_not_a_failure(self):
        d = decide(all_pass(zizmor=result("zizmor", "NOT_APPLICABLE")), "critical")
        self.assertEqual(d["verdict"], "PASS")

    def test_profile_thresholds_only_strengthen(self):
        semgrep_warn = Finding("semgrep", "r", "WARNING", "a.py", 1, "m")
        self.assertEqual(decide(all_pass(semgrep=result("semgrep", findings=[semgrep_warn])), "standard")["verdict"], "PASS")
        semgrep_warn = Finding("semgrep", "r", "WARNING", "a.py", 1, "m")
        self.assertEqual(decide(all_pass(semgrep=result("semgrep", findings=[semgrep_warn])), "business")["verdict"], "FAIL")
        order = ("standard", "business", "critical")
        for tool, rule in POLICY["block"].items():
            for low, high in zip(order, order[1:]):
                if tool == "osv-scanner":
                    self.assertGreaterEqual(rule[low], rule[high])
                else:
                    self.assertTrue(set(rule[low]) <= set(rule[high]), (tool, low, high))
        for p in order:
            self.assertEqual(POLICY["mandatory"][p], list(SCANNERS))

    def test_osv_cvss_thresholds_and_unknown_score(self):
        def osv(cvss):
            return result("osv-scanner", findings=[Finding("osv-scanner", "GHSA-x", "vulnerability", "r.txt", 0, "m", cvss)])
        self.assertEqual(decide(all_pass(**{"osv-scanner": osv(8.0)}), "standard")["verdict"], "PASS")
        self.assertEqual(decide(all_pass(**{"osv-scanner": osv(8.0)}), "business")["verdict"], "FAIL")
        self.assertEqual(decide(all_pass(**{"osv-scanner": osv(None)}), "business")["verdict"], "FAIL")
        self.assertEqual(decide(all_pass(**{"osv-scanner": osv(4.5)}), "critical")["verdict"], "FAIL")

    def test_any_secret_blocks_every_profile(self):
        for p in ("standard", "business", "critical"):
            leak = Finding("gitleaks", "github-pat", "secret", "a.py", 1, "secret")
            self.assertEqual(decide(all_pass(gitleaks=result("gitleaks", findings=[leak])), p)["verdict"], "FAIL")

    def test_preexisting_findings_do_not_block_new_ones_do(self):
        old = Finding("semgrep", "python-eval-exec", "ERROR", "a.py", 3, "eval")
        base = [result("semgrep", findings=[old])]
        cand_old = Finding("semgrep", "python-eval-exec", "ERROR", "a.py", 9, "eval")   # moved lines
        d = decide(all_pass(semgrep=result("semgrep", findings=[cand_old])), "critical", baseline=base)
        self.assertEqual(d["verdict"], "PASS")
        new = Finding("semgrep", "python-eval-exec", "ERROR", "b.py", 1, "eval")
        cand = result("semgrep", findings=[cand_old, new])
        d = decide(all_pass(semgrep=cand), "critical", baseline=base)
        self.assertEqual(d["verdict"], "FAIL")
        self.assertEqual([f.disposition for f in cand.findings], ["preexisting", "new"])

    def test_baseline_exemption_is_counted_per_occurrence(self):
        old = Finding("gitleaks", "generic-secret", "secret", "a.py", 1, "credential detected",
                      comparison_key="same-source-occurrence")
        baseline = [result("gitleaks", findings=[old])]
        existing = Finding("gitleaks", "generic-secret", "secret", "a.py", 1, "credential detected",
                           comparison_key="same-source-occurrence")
        added = Finding("gitleaks", "generic-secret", "secret", "a.py", 1, "credential detected",
                        comparison_key="same-source-occurrence")
        candidate = result("gitleaks", findings=[existing, added])

        decision = decide(all_pass(gitleaks=candidate), "critical", baseline=baseline)

        self.assertEqual(decision["verdict"], "FAIL")
        self.assertEqual([finding.disposition for finding in candidate.findings], ["preexisting", "new"])

    def test_exceptions(self):
        f = Finding("semgrep", "python-eval-exec", "ERROR", "a.py", 1, "eval")
        f.compute_fingerprint()
        doc = {"schema_version": "factory.security-exceptions/v1", "exceptions": [
            {"tool": "semgrep", "fingerprint": f.fingerprint, "reason": "reviewed", "approved_by": "example-owner",
             "expires_at": "2026-12-31T00:00:00Z"}]}
        exc = load_exceptions(doc, ["example-owner"], "2026-11-27T12:00:00Z")
        self.assertEqual(decide(all_pass(semgrep=result("semgrep", findings=[f])), "critical", exceptions=exc)["verdict"], "PASS")
        self.assertEqual(load_exceptions(doc, ["example-owner"], "2027-01-01T00:00:00Z"), {})          # expired
        with self.assertRaisesRegex(SecurityError, "not approved by a declared human approver"):
            load_exceptions(doc, ["someone-else"], "2026-11-27T12:00:00Z")
        doc["exceptions"][0]["tool"] = "gitleaks"
        with self.assertRaisesRegex(SecurityError, "not allowed for this scanner"):
            load_exceptions(doc, ["example-owner"], "2026-11-27T12:00:00Z")
        doc["exceptions"][0]["approved"] = True
        with self.assertRaisesRegex(SecurityError, "unknown field"):
            load_exceptions(doc, ["example-owner"], "2026-11-27T12:00:00Z")

    def test_evidence_records_are_valid_and_bound_to_candidate(self):
        leak = Finding("gitleaks", "github-pat", "secret", "a.py", 1, "secret")
        res = all_pass(gitleaks=result("gitleaks", findings=[leak]), zizmor=result("zizmor", "ERROR"))
        decide(res, "critical")
        recs = {r["kind"]: r for r in evidence_records(res, {}, CTX)}
        self.assertEqual(sorted(recs), ["gitleaks", "lint", "osv_scanner", "semgrep", "zizmor"])
        for r in recs.values():
            self.assertEqual(validate(EVIDENCE_SCHEMA, r), [])
            self.assertEqual(r["candidate_sha"], "1" * 40)
        self.assertEqual((recs["gitleaks"]["result"], recs["gitleaks"]["exit_code"]), ("FAIL", 1))
        self.assertEqual(recs["zizmor"]["result"], "ERROR")
        self.assertEqual((recs["semgrep"]["result"], recs["semgrep"]["exit_code"]), ("PASS", 0))


class ParserTests(unittest.TestCase):
    """Format tests: inputs follow each tool's documented JSON layout."""

    def test_exit_codes_outside_contract_are_errors(self):
        for parser, bad in ((parse_gitleaks, 2), (parse_semgrep, 2), (parse_osv, 127), (parse_zizmor, 1),
                            (parse_actionlint, 3), (parse_shellcheck, 4)):
            with self.subTest(parser.__name__):
                self.assertTrue(parser(bad, b"[]", Path("."))[1])

    def test_inconsistent_reports_are_errors(self):
        self.assertTrue(parse_gitleaks(1, b"[]", Path("."))[1])
        self.assertTrue(parse_osv(1, b'{"results": []}', Path("."))[1])
        self.assertEqual(parse_osv(128, b"", Path(".")), ([], None))

    def test_semgrep_fatal_errors_fail_closed(self):
        out = json.dumps({"results": [], "errors": [{"level": "error", "type": "Rule parse error"}]}).encode()
        self.assertTrue(parse_semgrep(0, out, Path("."))[1])
        ok = json.dumps({"results": [{"check_id": "rules.python-eval-exec", "path": "a.py", "start": {"line": 3},
                                      "extra": {"severity": "ERROR", "message": "m"}}], "errors": []}).encode()
        findings, err = parse_semgrep(1, ok, Path("."))
        self.assertEqual((err, findings[0].rule, findings[0].severity), (None, "python-eval-exec", "ERROR"))

    def test_baseline_does_not_hide_changed_or_duplicate_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "a.py"
            def leak(secret):
                source.write_text(f"key = '{secret}'\n", encoding="utf-8")
                return parse_gitleaks(1, json.dumps([{"RuleID": "generic-api-key", "File": str(source),
                    "StartLine": 1, "Description": "generic secret", "Secret": "[REDACTED]"}]).encode(), root)[0]
            old = leak("old-secret")
            same = leak("old-secret")
            changed = leak("new-secret")
            duplicate = [*same, *leak("old-secret")]
        for finding in (*old, *same, *changed):
            finding.compute_fingerprint()
        base = [result("gitleaks", findings=old)]
        self.assertEqual(decide(all_pass(gitleaks=result("gitleaks", findings=same)), "standard",
                                baseline=base)["verdict"], "PASS")
        self.assertEqual(decide(all_pass(gitleaks=result("gitleaks", findings=changed)), "standard",
                                baseline=base)["verdict"], "FAIL")
        self.assertEqual(decide(all_pass(gitleaks=result("gitleaks", findings=duplicate)), "standard",
                                baseline=base)["verdict"], "FAIL")
        self.assertNotIn("old-secret", repr(old[0]))
        self.assertNotIn("old-secret", json.dumps(evidence_records(base, {}, CTX)))


class CopyAndApplicabilityTests(unittest.TestCase):
    def test_module_extensions_require_semgrep(self):
        for suffix in (".mjs", ".cjs", ".mts", ".cts"):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as t:
                root = Path(t)
                (root / ("target" + suffix)).write_text("function f(x) { return x; }\n", encoding="utf-8")
                self.assertIsNone(applicability(root)["semgrep"])
                self.assertIsNone(applicability(root, {"target" + suffix})["semgrep"])

    def test_module_scan_coverage_and_original_fingerprint(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            source = root / "target.mts"
            source.write_text("function f(x) { return x; }\n", encoding="utf-8")

            def report(cmd, timeout):
                target = Path(cmd[-1])
                alias = target / "target.mts.ts"
                self.assertEqual(alias.read_bytes(), source.read_bytes())
                self.assertFalse((target / "target.mts").exists())
                data = {"paths": {"scanned": [str(alias)]}, "results": [{
                    "check_id": "js-eval", "path": str(alias), "start": {"line": 1},
                    "extra": {"severity": "ERROR", "message": "fixture", "lines": "fixture"}}]}
                return 1, json.dumps(data).encode(), b"", 0.0, ""

            with mock.patch.object(security_scan, "_find", return_value=Path("semgrep")), \
                    mock.patch.object(security_scan, "_run", side_effect=report):
                r = security_scan.run_scanner("semgrep", root, None, root)
                self.assertEqual(r.status, "PASS")
                self.assertEqual(r.findings[0].path, "target.mts")
                expected = Finding("semgrep", "js-eval", "ERROR", "target.mts", 1, "fixture")
                self.assertEqual(r.findings[0].fingerprint, expected.compute_fingerprint())
                self.assertEqual(decide(all_pass(semgrep=r), "standard")["verdict"], "FAIL")

            with mock.patch.object(security_scan, "_find", return_value=Path("semgrep")), \
                    mock.patch.object(security_scan, "_run",
                                      return_value=(0, b'{"results":[],"paths":{"scanned":[]}}', b"", 0.0, "")):
                r = security_scan.run_scanner("semgrep", root, None, root)
                self.assertEqual(r.status, "ERROR")
                self.assertEqual(decide(all_pass(semgrep=r), "standard")["verdict"], "ERROR")

            (root / "target.mts.ts").write_text("collision\n", encoding="utf-8")
            with mock.patch.object(security_scan, "_find", return_value=Path("semgrep")), \
                    mock.patch.object(security_scan, "_run") as run:
                self.assertEqual(security_scan.run_scanner("semgrep", root, None, root).status, "ERROR")
                run.assert_not_called()
            self.assertTrue(source.is_file())

    def test_module_scan_replaces_semgrep_default_ignore_list(self):
        # Semgrep's default ignore list skips test/ and tests/; the private alias tree carries an
        # explicit empty .semgrepignore so aliased modules there are scanned, and the candidate's
        # own .semgrepignore stays neutralized content.
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "repo"
            (root / "test").mkdir(parents=True)
            (root / "test" / "unit.test.mjs").write_text("function f(x) { return x; }\n", encoding="utf-8")
            (root / ".semgrepignore").write_bytes(b"test/\n")
            seen = {}

            def report(cmd, timeout):
                target = Path(cmd[-1])
                seen["ignore"] = (target / ".semgrepignore").read_bytes()
                seen["neutralized"] = (target / ".semgrepignore.factory-neutralized").read_bytes()
                alias = target / "test" / "unit.test.mjs.js"
                return 0, json.dumps({"paths": {"scanned": [str(alias)]}, "results": []}).encode(), b"", 0.0, ""

            with mock.patch.object(security_scan, "_find", return_value=Path("semgrep")), \
                    mock.patch.object(security_scan, "_run", side_effect=report):
                r = security_scan.run_scanner("semgrep", security_scan.private_copy(root, Path(t) / "copy"),
                                              None, Path(t))
            self.assertEqual(r.status, "PASS", r.reason)
            self.assertEqual(seen, {"ignore": b"", "neutralized": b"test/\n"})

    def test_scanner_scope_keeps_tracked_source_under_build_directory(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "repo"
            (root / "build").mkdir(parents=True)
            (root / "build/source.py").write_text("def reviewed(): return True\n", encoding="utf-8")
            (root / "README.md").write_text("project\n", encoding="utf-8")
            selected = {"README.md", "build/source.py"}
            copy = private_copy(root, Path(t) / "copy", selected)
            self.assertTrue((copy / "build/source.py").is_file())
            self.assertIsNone(applicability(copy, selected)["semgrep"])

    def test_selfscan_uses_indexed_git_paths_for_exact_scanner_input(self):
        from factory_security.selfscan import tracked_paths

        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "repo"
            root.mkdir()
            (root / "build").mkdir()
            (root / "build/reviewed.py").write_text("print('tracked')\n", encoding="utf-8")
            (root / "node_modules").mkdir()
            (root / "node_modules/generated.py").write_text("print('untracked')\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "add", "build/reviewed.py"], check=True)
            self.assertEqual(tracked_paths(root), {"build/reviewed.py"})

    def test_private_copy_strips_inline_directives_and_symlinks(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "p"
            root.mkdir()
            (root / "a.sh").write_bytes(b"#!/bin/bash\n# shellcheck disable=SC2086\necho $x\n")
            (root / "w.yml").write_bytes(b"x: 1 # zizmor: ignore[template-injection]\n")
            try:
                os.symlink(root / "a.sh", root / "link.sh")
            except OSError:
                pass
            out = private_copy(root, Path(t) / "copy")
            self.assertNotIn(b"shellcheck disable", (out / "a.sh").read_bytes())
            self.assertNotIn(b"zizmor: ignore", (out / "w.yml").read_bytes())
            self.assertFalse((out / "link.sh").exists())

    def test_private_copy_rejects_neutralized_destination_collision(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "project"
            root.mkdir()
            (root / ".semgrep.yml").write_text("rules: []\n", encoding="utf-8")
            (root / ".semgrep.yml.factory-neutralized").write_text("untrusted replacement\n", encoding="utf-8")
            with self.assertRaisesRegex(SecurityError, "path collision"):
                private_copy(root, Path(t) / "copy")

    def test_applicability_is_deterministic(self):
        with tempfile.TemporaryDirectory() as t:
            app = applicability(build_safe(Path(t) / "p"))
            self.assertTrue(all(v is None for v in app.values()), app)
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "p"
            root.mkdir()
            (root / "README.md").write_bytes(b"x\n")
            app = applicability(root)
            self.assertIsNone(app["gitleaks"])
            self.assertEqual(app["zizmor"], "no GitHub Actions workflows")

    def test_inline_workflow_shell_is_checked_by_actionlint_integration(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "repo"
            (root / ".github/workflows").mkdir(parents=True)
            (root / ".github/workflows/ci.yml").write_text(
                "jobs:\n  test:\n    steps:\n      - run: echo ok\n")
            self.assertIn("checked by actionlint", applicability(root)["shellcheck"])


class ActionlintShellcheckTests(unittest.TestCase):
    def test_pinned_shellcheck_is_required_and_passed_to_actionlint(self):
        with tempfile.TemporaryDirectory() as t:
            root, bin_dir = Path(t) / "repo", Path(t) / "bin"
            (root / ".github/workflows").mkdir(parents=True)
            bin_dir.mkdir()
            (root / ".github/workflows/ci.yml").write_text(
                "jobs:\n  test:\n    steps:\n      - run: echo ok\n")
            binaries = {tool: bin_dir / f"{tool}.exe" for tool in ("actionlint", "shellcheck")}
            for path in binaries.values():
                path.touch()

            with mock.patch.object(security_scan, "_find", side_effect=lambda tool, _: binaries.get(tool)), \
                    mock.patch.object(security_scan, "_run", return_value=(0, b"[]", b"", 0, "")) as run:
                result = security_scan.run_scanner("actionlint", root, bin_dir, Path(t) / "out")
            self.assertEqual(result.status, "PASS")
            command = run.call_args.args[0]
            self.assertIn(f"-shellcheck={binaries['shellcheck']}", command)

    def test_missing_pinned_shellcheck_makes_actionlint_error(self):
        with tempfile.TemporaryDirectory() as t:
            root, bin_dir = Path(t) / "repo", Path(t) / "bin"
            (root / ".github/workflows").mkdir(parents=True)
            bin_dir.mkdir()
            (root / ".github/workflows/ci.yml").write_text(
                "jobs:\n  test:\n    steps:\n      - run: echo ok\n")
            actionlint = bin_dir / "actionlint.exe"
            actionlint.touch()
            with mock.patch.object(security_scan, "_find",
                                   side_effect=lambda tool, _: actionlint if tool == "actionlint" else None), \
                    mock.patch.object(security_scan, "_run") as run:
                result = security_scan.run_scanner("actionlint", root, bin_dir, Path(t) / "out")
            self.assertEqual(result.status, "ERROR")
            self.assertIn("ShellCheck integration is required", result.reason)
            run.assert_not_called()


class InstallerTests(unittest.TestCase):
    def tarball(self, name, payload):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
        return buf.getvalue()

    def test_checksum_mismatch_refused_even_after_retry(self):
        calls = []

        def fetch(url):
            calls.append(url)
            return b"tampered"
        with tempfile.TemporaryDirectory() as t, mock.patch.object(tools, "host_platform", return_value="linux-x64"):
            with self.assertRaisesRegex(SecurityError, "checksum mismatch"):
                tools.install("gitleaks", Path(t), fetch=fetch)
            self.assertEqual(len(calls), 2)
            self.assertFalse(any(Path(t).iterdir()))

    def test_verified_archive_installs(self):
        data = self.tarball("gitleaks", b"#!/bin/sh\necho ok\n")
        spec = dict(tools.TOOLS["gitleaks"]["linux-x64"], sha256=hashlib.sha256(data).hexdigest())
        with tempfile.TemporaryDirectory() as t, mock.patch.object(tools, "host_platform", return_value="linux-x64"), \
                mock.patch.dict(tools.TOOLS["gitleaks"], {"linux-x64": spec}):
            path = tools.install("gitleaks", Path(t), fetch=lambda url: data)
            self.assertEqual(path.read_bytes(), b"#!/bin/sh\necho ok\n")

    def test_only_https_and_pinned_full_digests(self):
        with self.assertRaisesRegex(SecurityError, "only https"):
            tools._download("http://example.invalid/x")
        for name, spec in tools.TOOLS.items():
            for plat, s in spec.items():
                if plat == "version" or s.get("format") == "pip":
                    continue
                self.assertTrue(s["url"].startswith("https://github.com/"), name)
                self.assertRegex(s["sha256"], r"^[0-9a-f]{64}$")
                self.assertIn(f"/v{spec['version']}/", s["url"])

    def test_semgrep_lock_is_fully_hashed(self):
        lock = REPO_ROOT / "factory_security" / "locks" / "semgrep-linux-x64-py312.txt"
        if not lock.exists():
            self.skipTest("semgrep lock not generated yet (generated in Linux CI)")
        lines = [ln for ln in lock.read_text().splitlines() if ln and not ln.startswith("#")]
        self.assertTrue(any(ln.startswith("semgrep==1.187.0") for ln in lines))
        self.assertTrue(all("--hash=sha256:" in ln for ln in lines))


class RealScannerTests(unittest.TestCase):
    """Real binaries. Vulnerable tree must FAIL every applicable scanner; safe tree must not."""

    @classmethod
    def setUpClass(cls):
        if not BIN:
            if REQUIRE_ALL:
                raise AssertionError("FACTORY_SECURITY_BIN is required in CI")
            raise unittest.SkipTest("FACTORY_SECURITY_BIN not set; real scanners not available")
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.vuln = {r.tool: r for r in scan(build_vulnerable(base / "v"), "critical", Path(BIN), base / "vw")}
        cls.safe = {r.tool: r for r in scan(build_safe(base / "s"), "critical", Path(BIN), base / "sw")}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def need(self, tool):
        for r in (self.vuln[tool], self.safe[tool]):
            if r.status in ("SKIPPED", "ERROR"):
                if REQUIRE_ALL:
                    self.fail(f"{tool} could not run: {r.status} {r.reason}")
                self.skipTest(f"{tool} could not run on this host: {r.status} {r.reason}")

    def check(self, tool, rule_hint):
        self.need(tool)
        d = decide(list(self.vuln.values()), "critical")
        self.assertIn(tool, " ".join(d["reasons"]))
        self.assertTrue(any(rule_hint in f.rule for f in self.vuln[tool].findings),
                        [f.rule for f in self.vuln[tool].findings])
        self.assertFalse(any(is_block for is_block in (f.blocking for f in self.safe[tool].findings)))

    def test_gitleaks_detects_secret_despite_candidate_allowlists(self):
        self.check("gitleaks", "github")

    def test_semgrep_detects_code_injection_despite_nosemgrep(self):
        self.check("semgrep", "python")

    def test_real_semgrep_scans_every_supported_module_variant(self):
        self.need("semgrep")
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "tree"
            root.mkdir()
            expected = set()
            for suffix in (".mjs", ".cjs", ".mts", ".cts"):
                bad = root / ("bad" + suffix)
                bad.write_text("function bad(x) { return eval(x); }\n", encoding="utf-8")
                (root / ("safe" + suffix)).write_text("function safe(x) { return x; }\n", encoding="utf-8")
                expected.add(bad.name)
            # Directories on Semgrep's default ignore list are scanned too.
            for folder in ("test", "tests"):
                (root / folder).mkdir()
                (root / folder / "bad.test.mjs").write_text("function bad(x) { return eval(x); }\n",
                                                            encoding="utf-8")
                expected.add(f"{folder}/bad.test.mjs")
            r = security_scan.run_scanner("semgrep", root, Path(BIN), Path(t))
            self.assertEqual(r.status, "PASS", r.reason)
            self.assertEqual({f.path for f in r.findings if f.rule == "js-eval"}, expected)
            self.assertFalse(any(f.path.startswith("safe") for f in r.findings))
            self.assertEqual(decide(all_pass(semgrep=r), "standard")["verdict"], "FAIL")

    def test_osv_detects_vulnerable_dependency_despite_candidate_ignore(self):
        self.check("osv-scanner", "")

    def test_zizmor_detects_workflow_injection_despite_candidate_config(self):
        self.check("zizmor", "")

    def test_actionlint_detects_broken_workflow_despite_candidate_config(self):
        self.check("actionlint", "")

    def test_shellcheck_detects_unquoted_rm_despite_rc_and_directive(self):
        self.check("shellcheck", "SC2086")

    def test_safe_tree_decision(self):
        for tool in SCANNERS:
            r = self.safe[tool]
            if r.status in ("SKIPPED", "ERROR") and not REQUIRE_ALL:
                continue
            self.assertIn(r.status, ("PASS", "NOT_APPLICABLE"), (tool, r.status, r.reason,
                                                                [(f.rule, f.severity) for f in r.findings]))




class ReviewedMavenClosureTests(unittest.TestCase):
    def test_exact_extraction_required_and_baseline_cannot_exempt(self):
        import json
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from factory_exec.java_dependencies import JarPin
        from factory_security.scan import Finding, ToolResult, scan_reviewed_maven, merge_maven_decision
        pin = JarPin("org.example", "library", "1.0", "a" * 64, 1)
        package = {"ecosystem": "Maven", "name": "org.example:library", "version": "1.0"}
        def report(packages):
            return json.dumps({"results": [{"source": {"path": "reviewed-java.cdx.json"},
                                            "packages": [{"package": p} for p in packages]}]}).encode()
        for packages, status in (([package], "PASS"), ([], "ERROR"), ([package, package], "ERROR"),
                                  ([{**package, "version": "2.0"}], "ERROR")):
            with tempfile.TemporaryDirectory() as directory, \
                    patch("factory_security.scan._find", return_value=Path("osv")), \
                    patch("factory_security.scan._run", return_value=(0, report(packages), b"", 0, "")):
                result = scan_reviewed_maven((pin,), None, Path(directory) / "closure")
                self.assertEqual(result.status, status)
        existing = ToolResult("osv-scanner", "test", "PASS", 0)
        decision = {"verdict": "PASS", "reasons": []}
        finding = Finding("osv-scanner", "CVE-fixture", "vulnerability", "reviewed-java.cdx.json", 0, "fixture", 10)
        finding.compute_fingerprint()
        closure = ToolResult("osv-scanner", "test", "PASS", 1, findings=[finding], raw_sha256="b" * 64)
        merge_maven_decision([existing], decision, closure, "standard")
        self.assertEqual(decision["verdict"], "FAIL")
        self.assertTrue(finding.blocking)
        self.assertEqual(finding.disposition, "new")

    def test_native_repository_inventory_includes_plugins_and_multiple_versions(self):
        import json
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from factory_exec.java_repository import RepositoryPin
        from factory_security.scan import scan_reviewed_java_repository
        pins = (RepositoryPin("org.example", "plugin", "1.0", "jar", "a" * 64, 1),
                RepositoryPin("org.example", "plugin", "1.0", "pom", "b" * 64, 1),
                RepositoryPin("org.example", "plugin", "2.0", "pom", "c" * 64, 1))
        packages = [{"ecosystem": "Maven", "name": "org.example:plugin", "version": version}
                    for version in ("1.0", "2.0")]
        for inventory, status in ((packages, "PASS"), (packages[:1], "ERROR")):
            raw = json.dumps({"results": [{"source": {"path": "reviewed-java.cdx.json"},
                                            "packages": [{"package": p} for p in inventory]}]}).encode()
            with tempfile.TemporaryDirectory() as directory, \
                    patch("factory_security.scan._find", return_value=Path("osv")), \
                    patch("factory_security.scan._run", return_value=(0, raw, b"", 0, "")):
                work = Path(directory) / "closure"
                result = scan_reviewed_java_repository(pins, None, work)
                self.assertEqual(result.status, status)
                components = json.loads((work / "reviewed-java.cdx.json").read_text())["components"]
                self.assertEqual([c["version"] for c in components], ["1.0", "2.0"])
                self.assertEqual(components[0]["hashes"][0]["content"], "a" * 64)

    def test_reviewed_archive_inventory_rejects_missing_and_wrong_ecosystem(self):
        import json
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from factory_exec.native_packages import ArchivePin
        from factory_security.scan import scan_reviewed_archives
        for manager, ecosystem, name in (("pnpm", "npm", "@factory/demo"),
                                          ("composer", "Packagist", "factory/demo")):
            pin = ArchivePin(name, "1.2.3", "a" * 128)
            package = {"ecosystem": ecosystem, "name": name, "version": "1.2.3"}
            for rows, status in (([package], "PASS"), ([], "ERROR"),
                                 ([package, package], "ERROR"),
                                 ([{**package, "ecosystem": "Maven"}], "ERROR")):
                raw = json.dumps({"results": [{"source": {"path": "reviewed-packages.cdx.json"},
                                               "packages": [{"package": p} for p in rows]}]}).encode()
                with tempfile.TemporaryDirectory() as directory, \
                        patch("factory_security.scan._find", return_value=Path("osv")), \
                        patch("factory_security.scan._run", return_value=(0, raw, b"", 0, "")):
                    work = Path(directory) / "closure"
                    result = scan_reviewed_archives((pin,), manager, None, work)
                    self.assertEqual(result.status, status)
                    component = json.loads((work / "reviewed-packages.cdx.json").read_text())["components"][0]
                    self.assertEqual(component["hashes"][0]["alg"], "SHA-512")

    def test_hosted_reviewed_archive_sbom_extraction(self):
        import os
        import tempfile
        from pathlib import Path
        from factory_exec.native_packages import ArchivePin
        from factory_security.scan import scan_reviewed_archives
        binary_dir = os.environ.get("FACTORY_SECURITY_BIN")
        if not binary_dir:
            if os.environ.get("FACTORY_REQUIRE_ALL_SCANNERS") == "1":
                self.fail("required OSV scanner unavailable")
            self.skipTest("hosted scanner not configured")
        # Only coordinate extraction is under test; placeholder digests are
        # never used to download or authorize these package bytes.
        for manager, name, version in (("pnpm", "ansi-regex", "5.0.1"),
                                        ("composer", "psr/log", "3.0.2")):
            with self.subTest(manager=manager), tempfile.TemporaryDirectory() as directory:
                result = scan_reviewed_archives((ArchivePin(name, version, "a" * 128),),
                                                manager, Path(binary_dir), Path(directory) / "closure")
                self.assertEqual(result.status, "PASS", result.reason)

    def test_hosted_reviewed_maven_sbom_extraction(self):
        import os
        import tempfile
        from pathlib import Path
        from factory_exec.java_dependencies import JarPin
        from factory_exec.framework_binaries import JUNIT_SHA256, JUNIT_SIZE
        from factory_security.scan import scan_reviewed_maven
        binary_dir = os.environ.get("FACTORY_SECURITY_BIN")
        if not binary_dir:
            if os.environ.get("FACTORY_REQUIRE_ALL_SCANNERS") == "1":
                self.fail("required OSV scanner unavailable")
            self.skipTest("hosted scanner not configured")
        pin = JarPin("org.junit.platform", "junit-platform-console-standalone", "1.13.4",
                     JUNIT_SHA256, JUNIT_SIZE)
        with tempfile.TemporaryDirectory() as directory:
            result = scan_reviewed_maven((pin,), Path(binary_dir), Path(directory) / "closure")
            self.assertEqual(result.status, "PASS", result.reason)


if __name__ == "__main__":
    unittest.main()
