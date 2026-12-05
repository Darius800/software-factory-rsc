"""Offline tests for factory_governance. Test doubles stand in for the trusted
authority (FACTORY-CLOUD-06) and the evidence provenance channel; they exist
only here and are never shipped as defaults."""

import copy
import itertools
import json
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from factory_governance import GovernanceError  # noqa: E402
from factory_governance.authorization import (  # noqa: E402
    AuthorityResult, Cloud06Unavailable, InMemoryNonceLedger, check_authorization,
)
from factory_governance.canonical import canonical_bytes, digest, load_strict  # noqa: E402
from factory_governance.evidence import NoTrustedProvenance  # noqa: E402
from factory_governance.policy import (  # noqa: E402
    CORE_POLICY, check_changed_paths, path_matches, policy_digest, scope_conflicts,
)
from factory_governance.project import validate_project  # noqa: E402
from factory_governance.spec import validate_spec  # noqa: E402
from factory_governance.state import TRANSITIONS, GovernanceEngine  # noqa: E402

FIX = REPO_ROOT / "tests" / "fixtures" / "governance"
NOW = datetime(2026, 11, 27, 12, 0, 0, tzinfo=timezone.utc)
TESTS_SHA, CAND1, CAND2, CAND3 = "1" * 40, "2" * 40, "3" * 40, "4" * 40


def load(name: str, kind: str) -> dict:
    return load_strict((FIX / name / f"{kind}.json").read_bytes())


class AllowAuthority:
    """Test double for the future FACTORY-CLOUD-06 authority."""

    def __init__(self, durable: bool = False):
        self.durable = durable

    def verify(self, authorization):
        return AuthorityResult(True, self.durable, "test double")


class DurableLedgerDouble(InMemoryNonceLedger):
    durable = True


class TrustAll:
    """Test double: attests the declared class (except fixtures)."""

    def attest(self, ev):
        return None if ev["executor"]["class"] == "fixture" else ev["executor"]["class"]


_run = itertools.count(1000)


def make_auth(engine: GovernanceEngine, **over) -> dict:
    a = {
        "schema_version": "factory.authorization/v1",
        "authorizer": {"login": "example-owner", "kind": "human"},
        "repository": engine.project["repository"],
        "issue": engine.spec["source_issue"]["number"],
        "base_sha": engine.spec["base_sha"],
        "spec_id": engine.spec["spec_id"],
        "spec_digest": engine.spec_digest,
        "project_digest": engine.project_digest,
        "policy_digest": policy_digest(),
        "nonce": f"nonce-{next(_run)}-abcdefghijklmnopqrst",
        "issued_at": "2026-11-27T10:00:00Z",
        "expires_at": "2026-11-27T18:00:00Z",
        "operations": ["generate_tests", "implement", "verify", "review", "audit"],
        "authority": {"mechanism": "factory-cloud-06", "attestation": "opaque-test-attestation"},
    }
    a.update(over)
    return a


ROLE_ID = {"executor": "factory-executor", "tester": "factory-tester", "developer": "factory-developer",
           "reviewer": "factory-reviewer", "auditor": "factory-auditor", "architect": "factory-architect"}
CLASS_OF = {"tests_generated": "agent_verdict", "implementation": "agent_verdict", "review": "agent_verdict",
            "audit": "agent_verdict", "threat_model": "agent_verdict", "merge_observation": "human_observation"}
ROLE_OF = {"tests_generated": "tester", "implementation": "developer", "review": "reviewer",
           "audit": "auditor", "threat_model": "auditor", "merge_observation": "human_approver"}


def ev(engine, kind, candidate, result="PASS", criteria=None, **over) -> dict:
    cls = CLASS_OF.get(kind, "execution")
    role = ROLE_OF.get(kind, "executor")
    exit_code = None if cls != "execution" else (0 if result == "PASS" else 1)
    e = {
        "schema_version": "factory.evidence/v1",
        "kind": kind,
        "spec_id": engine.spec["spec_id"],
        "spec_digest": engine.spec_digest,
        "base_sha": engine.spec["base_sha"],
        "candidate_sha": candidate,
        "content_digest": "sha256:" + "ab" * 32,
        "criteria": criteria if criteria is not None else [],
        "executor": {"identity": "example-owner" if role == "human_approver" else ROLE_ID[role],
                     "role": role, "class": cls},
        "result": result,
        "exit_code": exit_code,
        "run": {"id": str(next(_run)), "attempt": 1, "job": "verify"},
        "artifacts": [],
        "produced_at": "2026-11-27T12:00:00Z",
    }
    e.update(over)
    return e


def all_acs(engine):
    return [ac["id"] for ac in engine.spec["acceptance_criteria"]]


def engine_for(name="web-portal", provenance=None, authority=None, ledger=None, spec=None, project=None):
    return GovernanceEngine(project or load(name, "project"), spec or load(name, "spec"),
                            authority or AllowAuthority(), provenance or TrustAll(),
                            ledger or InMemoryNonceLedger())


def stage_records(engine, stage, candidate, fail_kind=None):
    kinds = [k for k in engine.project["required_validations"]
             if {"GREEN_VERIFIED": ("green_tests", "regression", "lint", "typecheck", "coverage"),
                 "SECURITY_VERIFIED": ("gitleaks", "semgrep", "osv_scanner", "zizmor", "threat_model"),
                 "REVIEWED": ("review",), "AUDITED": ("audit",)}[stage].__contains__(k)]
    return [ev(engine, k, candidate, "FAIL" if k == fail_kind else "PASS",
               all_acs(engine) if k == "green_tests" else []) for k in kinds]


def to_implemented(engine, candidate=CAND1):
    t = engine.mark_spec_validated(engine.new_task())
    t = engine.authorize(t, make_auth(engine), NOW)
    t = engine.record_tests(t, ev(engine, "tests_generated", TESTS_SHA, criteria=all_acs(engine)))
    t = engine.verify_red(t, [ev(engine, "red_tests", TESTS_SHA, "FAIL", all_acs(engine))])
    return engine.record_implementation(t, ev(engine, "implementation", candidate,
                                              changed_paths=[engine.spec["scope"]["write"][0]]))


def to_go(engine, candidate=CAND1):
    t = to_implemented(engine, candidate)
    for stage, step in (("GREEN_VERIFIED", engine.verify_green), ("SECURITY_VERIFIED", engine.verify_security),
                        ("REVIEWED", engine.review), ("AUDITED", engine.audit)):
        t = step(t, stage_records(engine, stage, candidate))
    return engine.go(t)


# ---------------------------------------------------------------------------

class CanonicalTests(unittest.TestCase):
    def test_duplicate_keys_rejected(self):
        with self.assertRaises(GovernanceError):
            load_strict(b'{"a": 1, "a": 2}')
        with self.assertRaises(GovernanceError):
            load_strict(b'{"x": {"b": 1, "b": 1}}')

    def test_floats_nan_bom_rejected(self):
        for bad in (b'{"a": 1.5}', b'{"a": NaN}', b'{"a": Infinity}', b'\xef\xbb\xbf{}', b'\xff'):
            with self.subTest(bad=bad), self.assertRaises(GovernanceError):
                load_strict(bad)
        with self.assertRaises(GovernanceError):
            canonical_bytes({"a": 0.1})

    def test_canonical_form_is_order_independent(self):
        a = {"b": [1, {"y": "é", "x": True}], "a": None}
        b = json.loads(json.dumps({"a": None, "b": [1, {"x": True, "y": "é"}]}))
        self.assertEqual(canonical_bytes(a), canonical_bytes(b))
        self.assertEqual(canonical_bytes(a), '{"a":null,"b":[1,{"x":true,"y":"é"}]}'.encode())
        self.assertTrue(digest(a).startswith("sha256:") and len(digest(a)) == 71)


class PathTests(unittest.TestCase):
    def test_glob_semantics(self):
        self.assertTrue(path_matches(".github/**", ".github/workflows/x.yml"))
        self.assertTrue(path_matches("**/*.lock", "poetry.lock"))
        self.assertTrue(path_matches("**/*.lock", "a/b/composer.lock"))
        self.assertFalse(path_matches("src/*.py", "src/a/b.py"))

    def test_scope_conflicts(self):
        prot = CORE_POLICY["protected_paths"]
        self.assertTrue(scope_conflicts(".github/workflows/ci.yml", prot))
        self.assertTrue(scope_conflicts(".factory/**", prot))
        self.assertTrue(scope_conflicts("**/*.py", prot))          # too broad
        self.assertFalse(scope_conflicts("src/**", prot))
        self.assertFalse(scope_conflicts("src/app.py", prot))

    def test_changed_paths(self):
        prot = CORE_POLICY["protected_paths"]
        self.assertEqual(check_changed_paths(["src/a.py"], ["src/**"], prot), [])
        errs = check_changed_paths(["src/poetry.lock", "docs/x.md", "../etc", ".github/w.yml"], ["src/**"], prot)
        self.assertEqual(len(errs), 4)


class ProjectContractTests(unittest.TestCase):
    def test_fixtures_valid(self):
        for name in ("web-portal", "stock-service", "generic", "pilot"):
            with self.subTest(name=name):
                project = load(name, "project")
                validate_project(project)
                auditor = next(agent for agent in project["agents"] if agent["role"] == "auditor")
                self.assertEqual(
                    {field: auditor[field] for field in ("provider", "model", "model_family")},
                    {field: CORE_POLICY["default_auditor"][field]
                     for field in ("provider", "model", "model_family")},
                )

    def _bad(self, mutate, name="web-portal"):
        p = load(name, "project")
        mutate(p)
        with self.assertRaises(GovernanceError):
            validate_project(p)

    def test_cannot_weaken_core_minimums(self):
        self._bad(lambda p: p["protected_paths"].remove(".github/**"))
        self._bad(lambda p: p["required_validations"].remove("audit"))
        self._bad(lambda p: p["required_validations"].remove("threat_model"))      # critical minimum
        self._bad(lambda p: p.update(max_rework=3))
        self._bad(lambda p: p["budget"].update(max_minutes_per_run=999))
        self._bad(lambda p: p.update(auto_merge=True))
        self._bad(lambda p: p["human_approval"].update(require_codeowner=False))  # critical
        self._bad(lambda p: p["human_approval"].update(min_approvals=2))          # > approvers

    def test_strengthening_is_allowed(self):
        p = load("generic", "project")
        p["protected_paths"].append("infra/**")
        p["required_validations"].append("zizmor")
        p["max_rework"] = 1
        validate_project(p)

    def test_role_separation(self):
        def same_model(p):
            p["agents"][1]["model"] = "claude-sonnet"
        self._bad(same_model, "generic")
        def same_family(p):
            p["agents"][3]["model_family"] = "anthropic"
        self._bad(same_family, "stock-service")                                    # business
        def human_reviewer(p):
            p["agents"][3]["kind"] = "human"
        self._bad(human_reviewer)
        def approver_is_agent(p):
            p["human_approval"]["approvers"] = ["factory-developer"]
        self._bad(approver_is_agent)
        def executor_model(p):
            p["agents"][5]["provider"] = "anthropic"
        self._bad(executor_model)
        def no_tester(p):
            p["agents"][1]["role"] = "reviewer"
        self._bad(no_tester)

    def test_unknown_and_inconsistent_fields(self):
        self._bad(lambda p: p.update(approved=True))
        self._bad(lambda p: p.update(adapter="java"))
        self._bad(lambda p: p.update(profile="relaxed"))


class SpecContractTests(unittest.TestCase):
    def setUp(self):
        self.project = load("web-portal", "project")
        self.spec = load("web-portal", "spec")

    def _bad(self, mutate):
        s = copy.deepcopy(self.spec)
        mutate(s)
        with self.assertRaises(GovernanceError):
            validate_spec(s, self.project)

    def test_valid_specs(self):
        for name in ("web-portal", "stock-service", "generic"):
            with self.subTest(name=name):
                validate_spec(load(name, "spec"), load(name, "project"))

    def test_missing_required_fields(self):
        for key in ("spec_id", "base_sha", "scope", "acceptance_criteria", "exclusions",
                    "security_requirements", "test_plan", "rollback", "agents", "category", "priority"):
            with self.subTest(key=key):
                self._bad(lambda s, k=key: s.pop(k))

    def test_unknown_field_rejected(self):
        self._bad(lambda s: s.update(approved=True))
        self._bad(lambda s: s["scope"].update(admin=["**"]))

    def test_duplicate_keys_in_document(self):
        raw = (FIX / "web-portal" / "spec.json").read_text(encoding="utf-8")
        raw = raw.replace('"priority": "P2",', '"priority": "P2",\n  "priority": "P0",', 1)
        with self.assertRaises(GovernanceError):
            load_strict(raw)

    def test_duplicate_ids_and_dangling_references(self):
        self._bad(lambda s: s["acceptance_criteria"].append(dict(s["acceptance_criteria"][0])))
        self._bad(lambda s: s["acceptance_criteria"][0].update(requirement="REQ-9"))
        self._bad(lambda s: s["acceptance_criteria"].pop(0))        # REQ-1 uncovered
        self._bad(lambda s: s["test_plan"]["cases"].pop(0))         # AC-1 untested

    def test_scope_and_sha_rules(self):
        self._bad(lambda s: s["scope"]["write"].append(".github/workflows/ci.yml"))
        self._bad(lambda s: s["scope"]["write"].append("src/../.factory/x"))
        self._bad(lambda s: s["scope"]["write"].append("**/*.py"))
        self._bad(lambda s: s["scope"]["write"].append("conftest.py"))        # project-protected
        self._bad(lambda s: s.update(base_sha="0f" * 10))
        self._bad(lambda s: s.update(base_sha="0F" * 20))
        self._bad(lambda s: s.update(repository="example-owner/other"))
        self._bad(lambda s: s.update(base_branch="develop"))

    def test_policy_and_ambiguity(self):
        self._bad(lambda s: s.update(profile="business"))           # below critical project
        self._bad(lambda s: s["rollback"].update(required=False, plan=None))
        self._bad(lambda s: s["acceptance_criteria"][0].update(then="TBD"))
        self._bad(lambda s: s.update(objective="Improve things etc."))
        self._bad(lambda s: s["agents"].update(tester="factory-developer"))

    def test_scope_or_criteria_change_changes_digest(self):
        d0 = validate_spec(self.spec, self.project)
        s = copy.deepcopy(self.spec)
        s["scope"]["write"].append("plan_limits.py")
        self.assertNotEqual(validate_spec(s, self.project), d0)
        s = copy.deepcopy(self.spec)
        s["acceptance_criteria"][0]["then"] = "a warning is logged"
        self.assertNotEqual(validate_spec(s, self.project), d0)


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.engine = engine_for()

    def check(self, auth, verifier=None, ledger=None, now=NOW):
        e = self.engine
        return check_authorization(auth, project=e.project, project_digest=e.project_digest, spec=e.spec,
                                   spec_digest=e.spec_digest, now=now, verifier=verifier or AllowAuthority(),
                                   ledger=ledger or InMemoryNonceLedger())

    def test_bound_and_authenticated(self):
        d = self.check(make_auth(self.engine))
        self.assertTrue(d.authenticated)
        self.assertFalse(d.executable)                               # ledger not durable
        d = self.check(make_auth(self.engine), AllowAuthority(durable=True), DurableLedgerDouble())
        self.assertTrue(d.executable)

    def test_default_verifier_blocks(self):
        with self.assertRaises(GovernanceError) as cm:
            self.check(make_auth(self.engine), Cloud06Unavailable())
        self.assertIn("FACTORY-CLOUD-06", str(cm.exception))

    def test_fixture_file_never_authenticates(self):
        fixture = load("web-portal", "authorization.fixture")
        with self.assertRaises(GovernanceError):
            self.check(fixture, AllowAuthority(durable=True), DurableLedgerDouble())

    def test_approved_true_is_not_authorization(self):
        with self.assertRaises(GovernanceError):
            self.check({"approved": True})
        with self.assertRaises(GovernanceError):
            self.check(make_auth(self.engine, approved=True))

    def test_binding_failures(self):
        for over in ({"base_sha": "e" * 40}, {"spec_digest": "sha256:" + "0" * 64}, {"issue": 7},
                     {"policy_digest": "sha256:" + "1" * 64}, {"repository": "example-owner/other"},
                     {"authorizer": {"login": "mallory", "kind": "human"}},
                     {"authorizer": {"login": "example-owner", "kind": "model"}},
                     {"expires_at": "2026-11-27T11:00:00Z"},                     # expired
                     {"expires_at": "2026-11-29T10:00:00Z"},                     # > 24 h
                     {"issued_at": "2026-11-27T13:00:00Z", "expires_at": "2026-11-27T14:00:00Z"},
                     {"operations": ["merge"]}, {"nonce": "short"}):
            with self.subTest(over=over), self.assertRaises(GovernanceError):
                self.check(make_auth(self.engine, **over))

    def test_replay_rejected(self):
        ledger = InMemoryNonceLedger()
        auth = make_auth(self.engine)
        self.check(auth, ledger=ledger)
        with self.assertRaises(GovernanceError):
            self.check(auth, ledger=ledger)


class StateMachineTests(unittest.TestCase):
    def test_happy_path_to_merged_for_each_dispatchable_fixture(self):
        for name in ("web-portal", "generic"):
            with self.subTest(name=name):
                e = engine_for(name)
                t = to_go(e)
                self.assertEqual(t.state, "GO")
                self.assertFalse(t.agent_dispatch_allowed)           # offline doubles only
                t = e.observe_merge(t, ev(e, "merge_observation", CAND1,
                                          approvals=[{"login": "example-owner", "codeowner": True}]))
                self.assertEqual(t.state, "MERGED")
                self.assertEqual([h[1] for h in t.history][-3:], ["AUDITED", "GO", "MERGED"])

    def test_stock_service_without_adapter_cannot_be_authorized(self):
        e = engine_for("stock-service")
        t = e.mark_spec_validated(e.new_task())
        with self.assertRaises(GovernanceError):
            e.authorize(t, make_auth(e), NOW)

    def test_invalid_spec_cannot_build_engine(self):
        s = load("web-portal", "spec")
        s["scope"]["write"] = [".github/workflows/ci.yml"]
        with self.assertRaises(GovernanceError):
            engine_for(spec=s)

    def test_skipping_stages_rejected(self):
        e = engine_for()
        t = e.new_task()
        with self.assertRaises(GovernanceError):
            e.authorize(t, make_auth(e), NOW)                        # DRAFT -> AUTHORIZED
        t = e.mark_spec_validated(t)
        with self.assertRaises(GovernanceError):
            e.record_implementation(t, ev(e, "implementation", CAND1, changed_paths=["plan_authority.py"]))
        t = e.authorize(t, make_auth(e), NOW)
        with self.assertRaises(GovernanceError):
            e.verify_green(t, stage_records(e, "GREEN_VERIFIED", CAND1))
        e2 = engine_for()
        t = to_implemented(e2)
        t = e2.verify_green(t, stage_records(e2, "GREEN_VERIFIED", CAND1))
        with self.assertRaises(GovernanceError):
            e2.go(t)
        with self.assertRaises(GovernanceError):
            e2.observe_merge(t, ev(e2, "merge_observation", CAND1,
                                   approvals=[{"login": "example-owner", "codeowner": True}]))

    def test_transition_table_has_no_shortcuts(self):
        self.assertEqual(TRANSITIONS["SPEC_VALIDATED"], ("AUTHORIZED", "CANCELLED"))
        self.assertNotIn("GO", TRANSITIONS["REVIEWED"])
        self.assertEqual(TRANSITIONS["MERGED"], ())
        # MERGED is reachable only from the two human-merge verdicts (STRICT GO, FAST/STANDARD READY_FOR_MERGE).
        self.assertNotIn("MERGED", [s for k, v in TRANSITIONS.items() if k not in ("GO", "READY_FOR_MERGE")
                                    for s in v])

    def test_operation_must_be_authorized(self):
        e = engine_for()
        t = e.mark_spec_validated(e.new_task())
        t = e.authorize(t, make_auth(e, operations=["generate_tests"]), NOW)
        t = e.record_tests(t, ev(e, "tests_generated", TESTS_SHA, criteria=all_acs(e)))
        with self.assertRaises(GovernanceError):
            e.verify_red(t, [ev(e, "red_tests", TESTS_SHA, "FAIL", all_acs(e))])

    def test_red_must_fail_on_base(self):
        e = engine_for()
        t = e.mark_spec_validated(e.new_task())
        t = e.authorize(t, make_auth(e), NOW)
        t = e.record_tests(t, ev(e, "tests_generated", TESTS_SHA, criteria=all_acs(e)))
        t = e.verify_red(t, [ev(e, "red_tests", TESTS_SHA, "PASS", all_acs(e))])
        self.assertEqual(t.state, "BLOCKED")

    def test_implementation_outside_scope(self):
        e = engine_for()
        t = e.mark_spec_validated(e.new_task())
        t = e.authorize(t, make_auth(e), NOW)
        t = e.record_tests(t, ev(e, "tests_generated", TESTS_SHA, criteria=all_acs(e)))
        t = e.verify_red(t, [ev(e, "red_tests", TESTS_SHA, "FAIL", all_acs(e))])
        for paths in (["other.py"], [".github/workflows/x.yml"], ["poetry.lock"], ["conftest.py"]):
            with self.subTest(paths=paths), self.assertRaises(GovernanceError):
                e.record_implementation(t, ev(e, "implementation", CAND1, changed_paths=paths))


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.e = engine_for()
        self.t = to_implemented(self.e)

    def test_missing_required_evidence(self):
        recs = [r for r in stage_records(self.e, "GREEN_VERIFIED", CAND1) if r["kind"] != "regression"]
        with self.assertRaises(GovernanceError):
            self.e.verify_green(self.t, recs)

    def test_green_must_cover_every_criterion(self):
        recs = stage_records(self.e, "GREEN_VERIFIED", CAND1)
        recs[0]["criteria"] = ["AC-1"]
        with self.assertRaises(GovernanceError):
            self.e.verify_green(self.t, recs)

    def test_contradictory_evidence(self):
        recs = stage_records(self.e, "GREEN_VERIFIED", CAND1)
        recs.append(ev(self.e, "regression", CAND1, "FAIL"))
        with self.assertRaises(GovernanceError):
            self.e.verify_green(self.t, recs)

    def test_evidence_from_other_revision_or_spec(self):
        for over in ({"candidate_sha": CAND2}, {"spec_digest": "sha256:" + "9" * 64}, {"base_sha": "e" * 40}):
            recs = stage_records(self.e, "GREEN_VERIFIED", CAND1)
            recs[1].update(over)
            with self.subTest(over=over), self.assertRaises(GovernanceError):
                self.e.verify_green(self.t, recs)

    def test_pending_checks_block_approval(self):
        for res in ("SKIPPED", "ERROR"):
            recs = stage_records(self.e, "GREEN_VERIFIED", CAND1)
            recs[1].update(result=res, exit_code=0 if res == "SKIPPED" else 2)
            with self.subTest(res=res), self.assertRaises(GovernanceError):
                self.e.verify_green(self.t, recs)

    def test_untrusted_and_fake_evidence(self):
        e = engine_for(provenance=NoTrustedProvenance())
        with self.assertRaises(GovernanceError):
            to_implemented(e)                                     # default: nothing trusted
        recs = stage_records(self.e, "GREEN_VERIFIED", CAND1)
        recs[1]["executor"]["class"] = "fixture"
        with self.assertRaises(GovernanceError):
            self.e.verify_green(self.t, recs)
        recs = stage_records(self.e, "GREEN_VERIFIED", CAND1)
        recs[1]["executor"].update(identity="factory-developer", role="developer", **{"class": "agent_verdict"})
        recs[1]["exit_code"] = None
        with self.assertRaises(GovernanceError):                  # agent claim for objective control
            self.e.verify_green(self.t, recs)
        recs = stage_records(self.e, "GREEN_VERIFIED", CAND1)
        recs[1]["exit_code"] = 1                                  # PASS with failing exit
        with self.assertRaises(GovernanceError):
            self.e.verify_green(self.t, recs)

    def test_evidence_reuse_rejected(self):
        recs = stage_records(self.e, "GREEN_VERIFIED", CAND1)
        t = self.e.verify_green(self.t, recs)
        sec = stage_records(self.e, "SECURITY_VERIFIED", CAND1)
        with self.assertRaises(GovernanceError):
            self.e.verify_security(t, sec + [recs[0]])


class RoleTests(unittest.TestCase):
    def setUp(self):
        self.e = engine_for()
        t = to_implemented(self.e)
        t = self.e.verify_green(t, stage_records(self.e, "GREEN_VERIFIED", CAND1))
        self.t = self.e.verify_security(t, stage_records(self.e, "SECURITY_VERIFIED", CAND1))

    def test_developer_cannot_approve_own_change(self):
        r = ev(self.e, "review", CAND1)
        r["executor"]["identity"] = "factory-developer"
        with self.assertRaises(GovernanceError):
            self.e.review(self.t, [r])
        r = ev(self.e, "review", CAND1)
        r["executor"].update(identity="factory-developer", role="developer")
        with self.assertRaises(GovernanceError):
            self.e.review(self.t, [r])

    def test_auditor_can_block(self):
        t = self.e.review(self.t, [ev(self.e, "review", CAND1)])
        t = self.e.audit(t, [ev(self.e, "audit", CAND1, "BLOCK")])
        self.assertEqual(t.state, "BLOCKED")

    def test_auditor_cannot_override_failed_objective_control(self):
        e = engine_for()
        t = to_implemented(e)
        t = e.verify_green(t, stage_records(e, "GREEN_VERIFIED", CAND1, fail_kind="regression"))
        self.assertEqual(t.state, "REWORK_REQUIRED")
        with self.assertRaises(GovernanceError):
            e.audit(t, [ev(e, "audit", CAND1)])
        r = ev(self.e, "regression", CAND1)
        with self.assertRaises(GovernanceError):                  # objective evidence in audit stage
            self.e.review(self.t, [ev(self.e, "review", CAND1), r])

    def test_only_auditor_blocks(self):
        with self.assertRaises(GovernanceError):
            self.e.review(self.t, [ev(self.e, "review", CAND1, "BLOCK")])

    def test_human_approval_cannot_be_simulated(self):
        e = engine_for()
        t = to_go(e)
        for over in ({"executor": {"identity": "factory-auditor", "role": "human_approver",
                                   "class": "human_observation"}},
                     {"executor": {"identity": "example-owner", "role": "human_approver", "class": "agent_verdict"}}):
            with self.subTest(over=over), self.assertRaises(GovernanceError):
                e.observe_merge(t, ev(e, "merge_observation", CAND1,
                                      approvals=[{"login": "example-owner", "codeowner": True}], **over))


class ReworkAndMergeTests(unittest.TestCase):
    def test_rework_limit(self):
        e = engine_for()
        t = to_implemented(e, CAND1)
        for i, cand in enumerate((CAND2, CAND3)):
            t = e.verify_green(t, stage_records(e, "GREEN_VERIFIED", t.candidate_sha, fail_kind="green_tests"))
            self.assertEqual((t.state, t.rework_count), ("REWORK_REQUIRED", i + 1))
            t = e.record_implementation(t, ev(e, "implementation", cand, changed_paths=["plan_authority.py"]))
        t = e.verify_green(t, stage_records(e, "GREEN_VERIFIED", CAND3, fail_kind="green_tests"))
        self.assertEqual((t.state, t.rework_count), ("BLOCKED", 3))

    def test_rework_needs_new_candidate_and_fresh_evidence(self):
        e = engine_for()
        t = to_implemented(e, CAND1)
        old = stage_records(e, "GREEN_VERIFIED", CAND1, fail_kind="regression")
        t = e.verify_green(t, old)
        with self.assertRaises(GovernanceError):
            e.record_implementation(t, ev(e, "implementation", CAND1, changed_paths=["plan_authority.py"]))
        t = e.record_implementation(t, ev(e, "implementation", CAND2, changed_paths=["plan_authority.py"]))
        with self.assertRaises(GovernanceError):                  # evidence of the old revision
            e.verify_green(t, stage_records(e, "GREEN_VERIFIED", CAND1))

    def test_scope_change_during_rework(self):
        e = engine_for()
        t = to_implemented(e, CAND1)
        t = e.verify_green(t, stage_records(e, "GREEN_VERIFIED", CAND1, fail_kind="regression"))
        spec = load("web-portal", "spec")
        spec["scope"]["write"].append("plan_limits.py")
        e2 = engine_for(spec=spec)
        with self.assertRaises(GovernanceError):
            e2.record_implementation(t, ev(e2, "implementation", CAND2, changed_paths=["plan_limits.py"]))

    def test_cancelled_requires_new_valid_authorization(self):
        ledger = InMemoryNonceLedger()
        e = engine_for(ledger=ledger)
        t = e.mark_spec_validated(e.new_task())
        first = make_auth(e)
        t = e.authorize(t, first, NOW)
        t = e.cancel(t, "human cancelled")
        with self.assertRaises(GovernanceError):
            e.record_tests(t, ev(e, "tests_generated", TESTS_SHA, criteria=all_acs(e)))
        with self.assertRaises(GovernanceError):
            e.authorize(t, first, NOW)                            # replayed nonce
        with self.assertRaises(GovernanceError):
            e.authorize(t, make_auth(e, expires_at="2026-11-27T11:00:00Z"), NOW)
        t = e.authorize(t, make_auth(e), NOW)
        self.assertEqual((t.state, t.rework_count, t.candidate_sha), ("AUTHORIZED", 0, None))
        with self.assertRaises(GovernanceError):
            e.cancel(e.cancel(t, "again"), "twice")

    def test_unauthorized_merge(self):
        e = engine_for()
        t = to_go(e)
        cases = [
            {"approvals": [{"login": "example-owner", "codeowner": False}]},             # critical: codeowner
            {"approvals": [{"login": "mallory", "codeowner": True}]},
            {"approvals": [{"login": "example-owner", "codeowner": True}],
             "executor": {"identity": "mallory", "role": "human_approver", "class": "human_observation"}},
            {"approvals": [{"login": "example-owner", "codeowner": True}], "result": "FAIL"},
            {"approvals": [{"login": "example-owner", "codeowner": True}], "candidate_sha": CAND2},
        ]
        for over in cases:
            with self.subTest(over=over), self.assertRaises(GovernanceError):
                e.observe_merge(t, ev(e, "merge_observation", CAND1, **over))
        with self.assertRaises(GovernanceError):                   # no evidence of a human merge
            e.observe_merge(t, {"kind": "merge_observation", "auto": True})


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-B", "-m", "factory_governance", *args],
                              cwd=REPO_ROOT, capture_output=True, text=True).returncode

    def test_exit_codes(self):
        g = FIX / "web-portal"
        self.assertEqual(self.run_cli("validate-spec", str(g / "project.json"), str(g / "spec.json")), 0)
        self.assertEqual(self.run_cli("validate-spec", str(g / "project.json"),
                                      str(FIX / "generic" / "spec.json")), 1)
        self.assertEqual(self.run_cli("validate-project", str(g / "missing.json")), 1)
        self.assertEqual(self.run_cli("bogus"), 2)


if __name__ == "__main__":
    unittest.main()
