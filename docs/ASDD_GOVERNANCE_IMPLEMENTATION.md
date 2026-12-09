# ASDD Governance Engine — implementation (FACTORY-CORE-04A)

Status legend:
- **IMPLEMENTED_OFFLINE**: code and unit tests exist; never run in a real pipeline.
- **NOT_EXERCISED**: contract or interface exists; no real artifact has passed through it.
- **BLOCKED**: needs a component that is not available (mainly FACTORY-CLOUD-06).
- **NOT_IMPLEMENTED**: not in this phase.

**ASDD conformance: NOT CLAIMED.** The Factory is **ASDD-based, not ASDD compliant**.
Several normative MUSTs are not implemented or not exercised, and OP.1 and OP.2 are
explicit divergences (see §6). This package is a governance core, not a conforming pipeline.

Decisions recorded for FACTORY-CORE-04B:
- Claude Sonnet is the **default** Developer of the Factory roster, not a universal
  requirement of the engine. The engine accepts any model in the `developer` entry of a
  project contract; its only constraint is that tester, reviewer and auditor use a
  different model (and a different family for `business`/`critical`). No adaptation is
  pending for this point.
- Deterministic controls (schema, binding, red/green, scanners, scope, rework limit,
  freshness) can block a task independently of the Auditor verdict. An Auditor `PASS`
  never overrides a failed or missing deterministic check.
- `Task.agent_dispatch_allowed` remains `False` in this phase. No new authorization or
  persistence mechanism is introduced.

## 1. References

| Source | Revision |
|---|---|
| `OneHillAI/ASDD` `STANDARD.md` (v0.1 draft) | `5508b78a2176af10a7f1abbafa40eff706b2cfc1` (2026-10-22) |
| `OneHillAI/ASDD` `standards/spec-driven.md` | same revision |
| `OneHillAI/ASDD` `CONFORMANCE.md` | same revision |
| Maintainer's private design notes | not published |

ASDD v0.1 is a moving draft. Any future claim must cite the revision it was checked against.
The ASDD framework is not installed or vendored; only the contracts below are implemented.

## 2. Architecture implemented

```
factory_governance/            (pure Python 3.11, stdlib only, no I/O except the CLI)
  canonical.py      strict JSON load + canonical serialization + sha256 digest
  schema.py         minimal closed-object schema validator
  policy.py         Core minimum policy, profiles, path/glob rules
  project.py        Project Contract  factory.project/v1
  spec.py           Specification Contract  factory.spec/v1
  authorization.py  Authorization Contract  factory.authorization/v1 + verifier interfaces
  evidence.py       Evidence Contract  factory.evidence/v1 + provenance interface
  state.py          deterministic task state machine (GovernanceEngine)
  extensions.py     interfaces for future integrations (none implemented)
  __main__.py       CLI: digest | validate-project | validate-spec
tests/test_governance.py       51 tests (70 in the full suite with tests/test_integrity.py)
tests/fixtures/governance/     web-portal, stock-service, generic
```

Separate from the accredited portability component (`.github/actions/factory-core/`,
manifest digest `938c8c61…6216`), which is unchanged.

Design rules:
- No model calls, no network, no secrets, no execution of generated code.
- No clock reads: `now` is an argument. Same inputs give the same decision.
- Fail closed: every refusal raises `GovernanceError` with ordered reasons.
- Defaults refuse: `Cloud06Unavailable` (authority) and `NoTrustedProvenance` (evidence)
  reject everything. Positive paths run only with test doubles inside `tests/`.
- It never merges, pushes, dispatches agents or orchestrates jobs. It is the policy
  decision core that FACTORY-CLOUD-06 (or a future pipeline) calls. It does not duplicate
  that orchestrator.

## 3. Canonical serialization

Used for every digest (`sha256:<64 hex>`):
UTF-8 without BOM; keys sorted by code point; no duplicate keys; separators `,` `:` with
no whitespace; non-ASCII emitted literally; integers only (floats, NaN, Infinity rejected).
Input parsing rejects duplicate keys, floats, NaN/Infinity, BOM and invalid UTF-8.

## 4. Contracts

All objects are closed: unknown fields are errors. Full SHAs (40 hex) and full digests only.

### 4.1 Project Contract `factory.project/v1`

Fields: `project{id,name}`, `repository`, `authorized_branch`, `profile`
(`standard|business|critical`), `language`, `adapter`, `protected_paths[]`, `agents[]`
(`role, identity, kind, provider, model, model_family`), `required_validations[]`,
`max_rework`, `budget{…}`, `human_approval{approvers[], min_approvals, require_codeowner}`,
`auto_merge`.

Core minimums (`policy.CORE_POLICY`, bound into authorizations by `policy_digest`).
Policy version `factory.core-policy/v2` (FACTORY-CORE-05C) added the Skills Engine and agent
instruction paths. Its digest differs from v1, so **every authorization bound to v1 is
invalid**, and every Project Contract must list the new protected paths.
A client may add, never remove or relax:

| Control | standard | business | critical |
|---|---|---|---|
| Required validations | red_tests, green_tests, regression, gitleaks, semgrep, osv_scanner, review, audit | + zizmor, coverage | + threat_model |
| Max rework (absolute) | 2 | 2 | 2 |
| Human approvals | ≥ 1 | ≥ 1 | ≥ 1 + CODEOWNER |
| Tester/reviewer/auditor vs developer | distinct model | distinct model family | distinct model family |
| Auto-merge | forbidden | forbidden | forbidden |
| Protected paths | `.github/**`, `.factory/**`, `factory_governance/**`, `AGENTS.md`, `CLAUDE.md`, `.claude/**`, `CODEOWNERS`, scanner configs, lockfiles; v2: `factory_skills/**`, `.agents/**`, `.codex/**`, `**/.claude/**`, `**/.agents/**`, `**/.codex/**`, `**/AGENTS.md`, `**/CLAUDE.md`, `**/SKILL.md`, `.gitattributes`, `**/.gitattributes`, `.gitmodules` | same | same |
| Protected path matching | case-insensitive; segments ending in `.` and Windows device names refused (v2) | same | same |
| Budget caps | runs/day 20, min/run 120, invocations/task 12, tokens/invocation 64000 | same | same |

Role rules: exactly one architect, tester, developer, reviewer, auditor and executor;
tester/developer/reviewer/auditor are `model`; executor is `tool` with provider
`deterministic`; identities are unique; human approvers are logins, never agent
identities, and no agent entry can hold the approver role.

### 4.2 Specification Contract `factory.spec/v1`

Fields: `spec_id` (`^[A-Z]{2,6}-[0-9]{4}$`), `title`, `source_issue{repository,number}`,
`repository`, `base_branch`, `base_sha`, `profile`, `category`, `priority`, `objective`,
`requirements{functional[REQ-n], non_functional[NFR-n]}`, `scope{write[], read[]}`,
`exclusions[]`, `constraints[]`, `acceptance_criteria[AC-n → REQ/NFR, given/when/then, optional args]`,
`security_requirements[SEC-n]`, `test_plan{strategy, cases[AC-n, level]}`,
`dependencies[]`, `risks[RISK-n + mitigation]`, `rollback{required, plan}`,
`agents{architect, tester, developer, reviewer, auditor}`.

`args` is the literal JSON argument list of the target call for that criterion (no floats;
`[]` is a legitimate call without arguments). It is declared for every criterion or for none.
When declared, every Tester oracle case of the criterion must carry exactly those arguments
(canonical JSON, so `true` is not `1`) and no keyword arguments. Independently, every oracle
case must state `args` explicitly; the Tester stage refuses an oracle that omits them, and RED
and GREEN refuse to execute a stored oracle whose inputs are not bound (CEAC-0107).

Semantic checks: repository, issue repository and branch match the project; profile ≥
project profile; every requirement has an AC; every AC references a real requirement and
has a planned test; IDs unique; write scope is safe, anchored and does not overlap
protected paths; rollback plan mandatory for critical; agents match the project roster;
placeholder text (`TBD`, `TODO`, `??`, trailing `etc.`) rejected; ≤ 16 KiB canonical.

The approved digest is **not embedded** in the spec (circular). It is `digest(spec)` and
lives in the authorization and in every evidence record. Changing scope, criteria or any
other field changes the digest and invalidates prior approval and evidence.

Example (abridged, full file in `tests/fixtures/governance/generic/spec.json`):

```json
{"schema_version": "factory.spec/v1", "spec_id": "GEN-0001",
 "base_sha": "0f0f…0f", "profile": "standard", "category": "feature", "priority": "P2",
 "scope": {"write": ["src/users/validate.ts", "src/users/validate.test.ts"], "read": ["src/users/**"]},
 "acceptance_criteria": [{"id": "AC-1", "requirement": "REQ-1", "given": "a 65 character username",
   "when": "the user registers", "then": "the request is rejected with HTTP 422"}], "…": "…"}
```

### 4.3 Authorization Contract `factory.authorization/v1`

Fields: `authorizer{login, kind:"human"}`, `repository`, `issue`, `base_sha`, `spec_id`,
`spec_digest`, `project_digest`, `policy_digest`, `nonce` (≥ 22 url-safe chars),
`issued_at`, `expires_at` (≤ 24 h window), `operations[]`
(`generate_tests|implement|verify|review|audit|publish_branch`; no merge operation exists),
`authority{mechanism: "factory-cloud-06"|"fixture", attestation}`.

Three distinct results:
1. **schema_valid**: closed schema. `{"approved": true}` is rejected as unknown field.
2. **bound**: every field matches this repository, issue, base SHA, spec digest, project
   digest and Core policy digest; authorizer is a declared approver; not expired, not future.
3. **authenticated**: only an `AuthorityVerifier` can say so. The default
   `Cloud06Unavailable` refuses. `mechanism: "fixture"` is never authenticated.

`AuthorizationDecision.executable` (may a runner dispatch real agents) also requires
durable replay protection. `InMemoryNonceLedger` is not durable, so offline nothing is
executable, and `Task.agent_dispatch_allowed` stays `False`.

### 4.4 Evidence Contract `factory.evidence/v1`

Fields: `kind`, `spec_id`, `spec_digest`, `base_sha`, `candidate_sha`, `content_digest`,
`criteria[]`, `executor{identity, role, class}`, `result`
(`PASS|FAIL|ERROR|SKIPPED|BLOCK`), `exit_code`, `run{id, attempt, job}`,
`artifacts[{name, sha256}]`, `produced_at`, plus `changed_paths[]` (implementation) and
`approvals[]` (merge observation).

Classes: `execution` (deterministic tool, exit code required and consistent),
`agent_verdict` (captured model output), `human_observation` (verified human action),
`fixture` (never satisfies a gate). Each kind has one required class and allowed roles.

The record's own fields are claims. A record is accepted only if a `ProvenanceVerifier`
independently attests its class. The default `NoTrustedProvenance` attests nothing.
A digest or hash chain proves the record was not altered; it does not prove a test ran.

Freshness: evidence must match the current spec digest, base SHA and candidate SHA. Each
record digest is consumed once. Contradictory results for the same kind, candidate and
criteria are rejected. `SKIPPED` or `ERROR` blocks progress ("pending checks").

## 5. State machine

```
DRAFT ─▶ SPEC_VALIDATED ─▶ AUTHORIZED ─▶ TESTS_GENERATED ─▶ RED_VERIFIED ─▶ IMPLEMENTED
                               ▲                 │                              │  ▲
                               │                 └─▶ BLOCKED (tests not red)    ▼  │
                               │                                        GREEN_VERIFIED
                     new valid │                                              ▼
                 authorization │                                     SECURITY_VERIFIED
                               │                                              ▼
                 BLOCKED / CANCELLED ◀── rework > max_rework ──┐          REVIEWED
                                                               │              ▼
                 REWORK_REQUIRED ◀── FAIL at green/security/review/audit    AUDITED ── BLOCK ─▶ BLOCKED
                        │                                                     ▼
                        └─▶ IMPLEMENTED (new candidate, same spec)           GO ─▶ MERGED
Any non-terminal state ─▶ CANCELLED.  MERGED is terminal.
```

| Rule | Enforcement |
|---|---|
| No skipped stages | Explicit edge table `TRANSITIONS`; every event checks the current state |
| No authorization without valid spec | `GovernanceEngine` validates project and spec at construction; `authorize` only from `SPEC_VALIDATED` (or re-authorization) |
| No implementation without authorization | operations are checked per event against the authorization |
| No approval with pending tests | missing kinds, uncovered ACs, `SKIPPED`/`ERROR` refuse the transition; `go()` re-checks every required kind for the current candidate |
| No stale evidence | candidate/spec/base binding + consumed digests |
| No automatic merge | no merge operation; `MERGED` only from `GO` with verified `human_observation` evidence, approver login, approval count and CODEOWNER (critical) |
| Max two reworks | the third failure moves to `BLOCKED` |
| No scope change during rework | spec digest and scope fingerprint must equal those of the task |
| No resume after cancel without new authorization | `CANCELLED`/`BLOCKED` accept only `authorize` with a fresh nonce; candidate, evidence and rework counter reset |
| Red must be red | tests passing on base, or any AC not failing, moves to `BLOCKED` for human review |
| Auditor | `BLOCK` moves to `BLOCKED`; an auditor `PASS` cannot satisfy or bypass failed objective checks (stages are strictly ordered and each needs its own evidence) |

## 6. ASDD requirement matrix (revision `5508b78`)

| Req | Topic | Status | Notes |
|---|---|---|---|
| STD 1.1 | Agent-produced artifacts identifiable | NOT_IMPLEMENTED | Agent identities modeled; GitHub account profiles out of scope |
| STD 1.2 | Disclosure trailer | NOT_IMPLEMENTED | Future publish job |
| STD 1.3 | Audit trail of every agent action | NOT_EXERCISED | `Task.history` records transitions and evidence digests; not retained, not per action |
| STD 2.1 | Named scoped agent identities | IMPLEMENTED_OFFLINE | Project roster, unique identities, role binding on evidence |
| STD 2.2 | Human approval on protected paths, mechanically | NOT_EXERCISED | Merge observation requires approver + CODEOWNER (critical); branch protection not configured |
| STD 2.3 | Human accountable | IMPLEMENTED_OFFLINE | Authorizer must be a declared human approver |
| STD 3.1 | Untrusted input as data | NOT_EXERCISED | Only a schema-valid spec is accepted as task input; prompt assembly not implemented |
| STD 3.2/3.4 | Read-only tokens, secret isolation | NOT_EXERCISED here | Proven for portability (PORT-03/04); not for agent jobs |
| STD 3.3 | No execution of model output; fixed allow-list | IMPLEMENTED_OFFLINE | Closed operation enum; library never executes anything |
| STD 3.5 | Policy decision point | IMPLEMENTED_OFFLINE | `GovernanceEngine` is the PDP core; not wired to a runtime |
| STD 3.6 | Rate limiting | NOT_EXERCISED | Budget caps in contract; no runtime counter |
| STD 4.1 | Quality gates in CI | NOT_EXERCISED | Required validations and stage gates; no CI integration |
| STD 4.2 | Independent anti-rubber-stamp pass | NOT_EXERCISED | Auditor stage mandatory with distinct model; independence of context not verifiable offline |
| STD 5.1–5.3 | Advisory merge, no auto-merge | IMPLEMENTED_OFFLINE | `auto_merge` must be false; no merge operation |
| STD 6.1 | Intake classification + disclosure/DCO | NOT_IMPLEMENTED | Category/priority in spec; DCO/disclosure checks absent |
| STD 6.2–6.4 | Review as recommendation, cross-check, merge gate | NOT_EXERCISED | Modeled by states REVIEWED → AUDITED → GO → MERGED |
| STD 7.1 | Adoption location | NOT_IMPLEMENTED | This doc is a start, not a conformance record |
| SD.1/SD.2 | Spec before build; definition of ready floor | IMPLEMENTED_OFFLINE | Outcomes (objective, requirements), scope, constraints, verification (AC + test plan) required |
| SD.3 | Category and priority | IMPLEMENTED_OFFLINE | Required fields |
| SD.4 | Explicit, recorded readiness decision | NOT_EXERCISED | Deterministic decision; not persisted |
| M.1 | Only schema-valid spec crosses inward | NOT_EXERCISED | Contract enforces it; membrane runtime absent |
| M.2 | Reference code never merged verbatim | NOT_IMPLEMENTED | No reference-code channel |
| M.3 | Knowledge base behind scoped consumer | NOT_IMPLEMENTED | Memory interfaces only |
| SA.1/SA.2 | Source-agnostic intake | IMPLEMENTED_OFFLINE | Contract is channel-neutral (issue is a reference only) |
| ID.1/ID.3/ID.4/ID.5 | Two-tier identity, DCO by human | NOT_IMPLEMENTED | Provider-neutral logins only |
| OP.1 | Developer is bring-your-own | DIVERGENCE (accepted) | The Factory roster supplies a default Developer (Claude Sonnet) instead of the contributor bringing their own. The developer model stays configurable per project contract |
| OP.2 | Deployment operates governance agents and tester | DIVERGENCE (accepted) | The same single maintainer operates the Developer and the governance agents; no contributor/deployment operator separation exists |
| OP.3 | Tester ≠ developer model | IMPLEMENTED_OFFLINE | Distinct model enforced; distinct family for business/critical |
| OP.5 | Each provisioned agent demonstrated on a real artifact | BLOCKED | Requires real runs (FACTORY-CLOUD-06) |
| CL.1–CL.3 | Claim protocol | NOT_IMPLEMENTED | Single-maintainer setup; gap for multi-contributor use |
| RR.1/RR.2 | Contributor reviewer distinct from governance reviewer | NOT_IMPLEMENTED | Only governance reviewer + auditor modeled |
| RR.3 | Governance reviewer and tester on models distinct from developer | IMPLEMENTED_OFFLINE | Enforced in project validation |

Differences from the standard (intentional): profiles `standard|business|critical` are
local risk tiers, not ASDD §8 profiles; red/green, rework limit and scanner gates are
local additions. Differences from the local design: JSON contracts instead of Markdown
front matter (no YAML parser needed); red verification mandatory in every profile;
lockfiles always protected (stricter than "allowed with spec").

## 7. FACTORY-CLOUD-06 dependencies

| Need | Interface here | Status |
|---|---|---|
| Authenticate the human authorizer | `AuthorityVerifier.verify()` | BLOCKED |
| Durable replay protection | `NonceLedger` with `durable = True` | BLOCKED |
| Trusted evidence channel (attest executor/agent/human records) | `ProvenanceVerifier.attest()` | BLOCKED |
| Orchestration, agent dispatch, artifact transport | none (consumer of this library) | out of scope; not duplicated |
| Persisted task state and audit trail | `Task` is serializable data; storage not implemented | BLOCKED |

Until these exist, no authorization is executable and no fixture can run real agents.

## 8. Integration points (interfaces in `extensions.py`)

No persistent semantic agent memory (Engram, Codebase Memory) is part of the Factory.

Skills Registry, Caveman (prompt compression), Threat Modeling and Secure Coding (review
lenses producing `agent_verdict`), Gitleaks, Semgrep, OSV-Scanner, Zizmor (scanner
adapters producing `execution` evidence), project adapters Python, TypeScript, Java, PHP. Integrations feed
evidence; none can change policy, contracts or validators. `factory_governance/**`,
`.factory/**` and `.github/**` are Core-protected paths, so ordinary tasks cannot
modify them.

## 9. Residual risks

- Glob overlap is conservative and partly static; suffix patterns (`**/*.lock`) are enforced
  only on concrete changed paths, which must be computed by the executor, not reported by an agent.
- `changed_paths`, `approvals` and results are trusted only as far as the provenance verifier is.
- Ambiguity detection is a small keyword list, not semantic review.
- Test doubles demonstrate positive paths; no real authority or evidence channel exists yet.
- Stock Service repository name is a placeholder; technology undecided (adapter `none` blocks authorization).
- ASDD v0.1 is a moving draft; requirements may change after revision `5508b78`.

## 10. Verification

    python -B -m unittest discover -s tests -v
    python -B -m factory_governance validate-spec tests/fixtures/governance/generic/project.json tests/fixtures/governance/generic/spec.json

### Model output limits

Policy version `factory.core-policy/v3` governs run count, run duration and agent invocations. New project
contracts omit `max_output_tokens_per_invocation`. The reader accepts that
legacy field for compatibility, and runtime provider calls ignore it. Existing
signed contracts retain their exact bytes. A new authorization binds the new
project and policy digests.

OpenCode Go requests the model's published output maximum from the service
catalog. If the live list only contains the model ID, the trusted published Go
catalog values are DeepSeek V4.1 Flash 384,000, MiMo V2.6 Pro 131,072, and GLM
5.3 131,072 output tokens. Model availability and quota still fail closed. The
context window is a separate value. Claude Sonnet 5.5 uses its documented
128,000 output maximum on the subscription-authenticated Claude Code path.
Codex Cloud review controls its own generation budget. Caveman controls
communication style only.

Provider completion logs retain numeric usage and allowlisted finish reasons
without prompts, model text or credentials.

Sources: [Go catalog](https://models.opencode.ai/providers/opencode-go/),
[Go model API](https://opencode.ai/docs/console/api/models/), and
[Claude Sonnet 5.5](https://platform.claude.com/docs/en/models/sonnet-5-5/overview).
