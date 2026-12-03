# Skills Registry and Engine — implementation (FACTORY-CORE-05A, revised by 05C)

Status legend (same as `ASDD_GOVERNANCE_IMPLEMENTATION.md`):
- **IMPLEMENTED_OFFLINE**: code and unit tests exist; never run in a real pipeline.
- **NOT_EXERCISED**: contract or interface exists; no real agent or provider has consumed it.
- **BLOCKED**: needs a component that is not available (mainly FACTORY-CLOUD-06).
- **NOT_IMPLEMENTED**: not in this phase.

The Skills Engine is a pure, deterministic, offline library. It never runs a model, a
provider, a skill, an installer or any content from a skill. It never dispatches agents:
`Task.agent_dispatch_allowed` in `factory_governance` stays `False`.

**Skill text is not a security boundary.** A skill tells a model what to do; it cannot stop
it. Isolation, permissions, network access and write scope must be enforced by trusted
external mechanisms (runner sandbox, tool allow-lists, token permissions, the governance
path checks). The capabilities in this catalog are declarations used for selection, not
enforcement.

FACTORY-CORE-05C fixed the findings of an independent audit of 05A; see §15.

## 1. References

| Source | Revision / access | Licence | Use |
|---|---|---|---|
| Agent Skills specification, `agentskills.io/specification` | read 2026-11-27; the page shows no version or date | — | SKILL.md layout and frontmatter limits (name 1–64, description 1–1024, body < 500 lines) |
| Claude Code skills docs, `code.claude.com/docs/en/skills` | read 2026-11-27; no page version | — | Load locations, frontmatter fields, `!` command injection, `disableSkillShellExecution` |
| `JuliusBrussee/caveman` `skills/caveman/SKILL.md` | `e74a11ccdb38b98d15c9f9545787c907dd15f0ab` (blob `9a94044`) | Apache-2.0 (`LICENSE` blob `d645695`) | Text basis of the derived `caveman` skill |
| `mattpocock/skills` `skills/productivity/grill-me/SKILL.md` | `6f7f7831a625f040a8e06a0e7954826b87ce775a` | MIT | Evaluated only. At this revision it is a one-line redirect to another skill; nothing reused |
| `vercel-labs/skills` `skills/find-skills/SKILL.md` | `e7fd0e9e52f029fe87729d8185cb8caf7049f678` | MIT | Evaluated only. It installs skills with `npx skills add`; nothing reused |
| Maintainer's private design notes | not published | — | Requirements, roles, threats |

No skill installer was run and `npx skills add` was not used. Upstream files were read with
`gh api` at the pinned revisions.

## 2. Architecture

```
factory_skills/                (Python 3.11, stdlib only; depends on factory_governance)
  policy.py         skills policy v2: role/phase pairs, state->phase, delivery rules, capabilities, budgets
  registry.py       factory.skills-registry/v1 schema, safe loader, content lint, frozen data, integrity re-check
  trust.py          trust anchor: APPROVED_REGISTRY_DIGEST (None) and CANDIDATE_REGISTRY_DIGEST
  selector.py       deterministic selection; verify_selection() recomputes and compares
  adapters.py       render() recomputes the selection; claude, chat (OpenCode Go), codex; byte accounting
  communication.py  normal/compact profiles; original is the source of truth; heuristic diagnostics
  metrics.py        byte/char sizes; factory.usage/v1 for provider-reported tokens
  discovery.py      find_local (catalog only), ambiguity_questions (grill-me helper)
  __main__.py       CLI: [--offline-candidate] validate | list | find | select | render
  catalog/
    registry.json                   the catalog (pinned by digest)
    skills/<id>/<version>/SKILL.md  skill text, ASCII, LF
    third_party/caveman/LICENSE     upstream licence, byte-identical
    third_party/caveman/NOTICE      attribution and statement of changes
tests/test_skills.py            85 tests (155 in the full suite)
```

Integration with governance, without duplicating FACTORY-CLOUD-06:
- Project and Specification Contracts are validated by `factory_governance` (`validate_project`,
  `validate_spec`). The selection binds `project_digest` and `spec_digest` computed with the
  same canonical serialization.
- `policy.PHASE_OF_STATE` maps each governance state in which an agent acts next to its phase.
  `select_skills(..., task_state=...)` refuses a phase that does not match that state.
- The engine prepares context only. Orchestration, dispatch and artifact transport stay in
  FACTORY-CLOUD-06.
- 05C changed `factory_governance/policy.py` (authorized, focused): Core policy v2 protects the
  Skills Engine and agent instruction paths (§15, FIX-02). No other governance file changed.
- The catalog is independent of the portability manifest (`938c8c61…6216`, unchanged).

## 3. Contracts

All objects are closed: unknown fields are errors. JSON is parsed by
`factory_governance.canonical.load_strict` (no duplicate keys, no floats, no BOM).

### 3.1 Registry `factory.skills-registry/v1`

Per skill: `id` (Agent Skills name rules), `version` (semver), `description`, `provenance
{source internal|derived|vendored, license, upstream{repository, revision, path, blob_sha,
license, license_files[]} | null, attribution}`, `files[{path, sha256, bytes}]`, `roles`,
`phases`, `profiles`, `languages`, `capabilities`, `delivery`, `priority` (0–100),
`requires`, `conflicts`, `max_context_bytes`, `mandatory[{roles?, phases?, profiles?,
risks_any?}]`, `approval{state approved|draft|revoked, authority "core-registry-digest",
reference}`. A skill scope and every mandatory condition must contain at least one allowed
role/phase pair.

**Approval.** Only `approved` skills are selectable, and the state is trusted only because the
whole registry matches a trusted digest held in `trust.py`:
- `APPROVED_REGISTRY_DIGEST` is the production approval, set only by a human maintainer. When
  it is `None`, `load_trusted_registry()` and the CLI without flags refuse.
- `CANDIDATE_REGISTRY_DIGEST` is the digest submitted for review. It is reachable only through
  `load_offline_candidate_registry()` or the CLI flag `--offline-candidate`. Every selection made
  that way carries `registry_trust: "offline-candidate"`. Tests use only this mechanism.

Changing any skill byte changes a file hash and the registry digest, so it needs a new digest
and a new explicit human approval. A client field such as `approved: true` is an unknown field
and is refused, both in the registry and in the client config.

Approved digest: `sha256:51365bdd7efd050236bc0ae68d6bccb4d3195cb36f4834d5872cc135cd1db7c1`,
approved explicitly by the maintainer for FACTORY-FINAL-01 and set as `APPROVED_REGISTRY_DIGEST`. It replaces the 05A candidate `sha256:3374e9c5…15f4`, which
was never approved.

### 3.2 Client config `factory.skills-config/v1`

`{schema_version, project_id, disable[], budget_bytes{role: n}?}`. A client may disable an
optional skill and lower a role budget. It may not add skills, enable unknown ids, raise a
budget above the Core value, disable a skill that is mandatory in context (refused, not
ignored) or carry any other field. The Project Contract `factory.project/v1` was not
changed, so this config is a separate file (intended location `.factory/skills.json`, a
protected path).

### 3.3 Selection `factory.skills-selection/v1` (closed schema)

Registry digest and trust, skills policy digest, project id and digest, spec id and digest,
task state, role, agent `{identity, provider, model}`, adapter, phase, profile, language, risk
tags, `budget{unit: "utf8_bytes", limit, selected_bytes}`, `selected[{id, version, mandatory,
priority, bytes, delivery, files[{path, sha256, bytes}], reason}]`, `rejected[{id, version,
reason}]` and `selection_digest`.

**A selection is never authority.** `verify_selection(registry, selection, project, spec, role,
phase, config, task_state)` validates the closed schema, recomputes the selection from the
caller's trusted inputs and requires byte-identical canonical equality; it reports the fields
that differ. `render()` does not accept a selection at all: it recomputes one and, if an
`expected_selection` is given, refuses any difference.

### 3.4 Usage `factory.usage/v1`

Provider-reported `input_tokens`, `output_tokens`, `cache_read_input_tokens`,
`cache_creation_input_tokens`, `tool_calls` (nullable until a provider reports them),
`token_source: "provider_reported"` and `skills_context{unit: "utf8_bytes", value}`.
Estimated tokens and savings fields are refused.

## 4. Catalog (candidate)

| Skill | Source | Roles | Phases | Mandatory when | Delivery | Priority | Bytes |
|---|---|---|---|---|---|---|---|
| `asdd` | internal | architect | specification | architect/specification | claude-native, inject | 90 | 2743 |
| `caveman` | derived (Apache-2.0) | all five | all | never | claude-native, inject | 20 | 2178 |
| `find-skills` | internal | architect, developer | specification, implementation | never | claude-native, inject | 10 | 1195 |
| `grill-me` | internal (requires `asdd`) | architect | specification | never | claude-native, inject | 70 | 1768 |
| `secure-coding` | internal | developer, reviewer, auditor | implementation, review, audit | developer/implementation; reviewer/review | all three | 100 | 3040 |
| `security-audit` | internal | reviewer, auditor | review, audit | auditor/audit; reviewer/review in business, critical | all three | 100 | 2433 |
| `tdd` | internal | tester, developer | tests, implementation | tester/tests; developer/implementation | claude-native, inject | 95 | 1916 |
| `threat-modeling` | internal | architect, developer, reviewer, auditor | specification, implementation, review, audit | critical: architect/specification, developer/implementation, auditor/audit; auditor/audit with `category:security` (any profile) or with `risks` (business) | all three | 85 | 1293 |

`caveman` has no `codex-review` delivery on purpose: it stays out of security review
instructions, so the Codex reviewer never receives it and it is listed as rejected.

### 4.1 Caveman decision

The upstream `skills/caveman/SKILL.md` is plain text with no scripts, but it is designed for an
interactive terminal session: it persists for the whole session, relays hook output, defines
slash commands and aliases to other skills (`ultracave`, `megacave`, `caveman-compress`). The
repository also ships hooks, plugins, installers, MCP servers and compression tools.
Decision: **derived skill, not a copy**. Reviewed text ideas were rewritten; every reference to
persistence, hooks, commands, aliases and compression tools was removed; rules were added that
protect acceptance criteria, identifiers, errors, risks, structured data and required
explanations, keep contracts, authorizations, operational actions, evidence and security
findings in normal prose, and make the original text the source of truth. The licence is kept
byte-identical and the changes are stated in `catalog/third_party/caveman/NOTICE` (Apache-2.0
§4). The description says it is not the official Caveman. No hook, plugin, installer, script or
command was imported.

### 4.2 Grill Me and Find Skills

- `grill-me` asks closed questions, one at a time, and records only human answers. It never
  invents an answer or marks anything approved. `discovery.ambiguity_questions()` is a
  deterministic pre-check that returns `answers: []` and `approved: false`.
- `find-skills` searches only the catalog listing it is given. `discovery.find_local()` has no
  network or install path.

## 5. Role matrix (Web Portal fixture, critical profile)

Only these role/phase pairs exist: architect/specification, tester/tests,
developer/implementation, reviewer/review, auditor/audit. Any other pair is refused.

| Role | Phase | Adapter | Mandatory | Optional | Selected bytes / budget |
|---|---|---|---|---|---|
| architect (Claude Opus) | specification | claude | asdd, threat-modeling | grill-me, caveman, find-skills | 9177 / 12000 |
| tester (DeepSeek) | tests | chat | tdd | caveman | 4094 / 8000 |
| developer (Claude Sonnet) | implementation | claude | secure-coding, tdd, threat-modeling | caveman, find-skills | 9622 / 12000 |
| reviewer (Codex) | review | codex | secure-coding, security-audit | threat-modeling | 6766 / 10000 |
| auditor (MiMo V2.6 Pro) | audit | chat | security-audit, threat-modeling | secure-coding, caveman | 8944 / 12000 |

Other fixtures: in `generic` (standard) threat modeling is optional for the developer and the
auditor; in `stock-service` (business) security audit is mandatory for the reviewer and threat
modeling for the auditor (the spec declares risks).

Example (abridged) from `python -m factory_skills --offline-candidate select <project> <spec> tester tests`:

```json
{"schema_version": "factory.skills-selection/v1", "registry_trust": "offline-candidate",
 "role": "tester", "phase": "tests", "adapter": "chat", "profile": "critical",
 "budget": {"unit": "utf8_bytes", "limit": 8000, "selected_bytes": 4094},
 "selected": [{"id": "tdd", "mandatory": true, "reason": "mandatory for this role, phase, profile and risk"},
              {"id": "caveman", "mandatory": false, "reason": "optional"}],
 "rejected": [{"id": "asdd", "reason": "role tester not in skill scope"}, "…"]}
```

## 6. Selection and context budget

Deterministic order of decisions, no model involved:
1. Re-check registry integrity. Validate project and spec with governance (spec optional only in
   the specification phase). Refuse any role/phase pair outside §5 and, when a governance task
   state is given, any phase that does not match it.
2. Scope per skill: role, phase, profile, language. Out of scope: rejected with reason.
3. Mandatory if any `mandatory` condition matches role, phase, profile and spec risk tags
   (`category:<c>`, `security_requirements`, `risks`, `rollback`).
4. Gates: approval state, capabilities granted to the role, **delivery supported by the agent's
   adapter**, client disable. A gate on a mandatory skill **blocks** selection; on an optional
   skill it rejects that skill with the reason.
5. Dependencies of mandatory skills become mandatory; an unavailable or undeliverable one blocks.
   Conflicts between mandatory skills block.
6. Mandatory bytes > budget: **block** ("nothing is truncated").
7. Optional skills by priority (high first, then id), each with its dependencies. The first
   optional that does not fit stops the list: every lower-priority optional is dropped with the
   reason. An optional skill that conflicts with a selected one is dropped.

Delivery required per adapter: claude — `claude-native` (and `inject` too when mandatory, since
mandatory skills are injected); chat — `inject`; codex — `codex-review`.

Budgets are **UTF-8 bytes of the exact skill files**, not tokens. Core role budgets: architect
12000, tester 8000, developer 12000, reviewer 10000, auditor 12000. Max skill file 12288 bytes.

## 7. Communication profiles

The original text is always the authoritative record. A compact text is an optional shorter
copy for low-stakes channels and never replaces the original.

- `profile_for(channel)`: compact is allowed only for `agent_message`, `status_report`, `summary`.
  `authorization`, `operational_action`, `evidence`, `risk_report`, `error_report`,
  `security_finding`, `security_decision`, `specification`, `contract`, `pull_request`,
  `human_message` and `question_to_human` always use the normal profile.
- `protected_sentences(text)`: a sentence with a negation or restriction, an
  error/risk/uncertainty marker, an operational action (deploy, restart, delete, migrate, roll
  back, approve, pay…), a security term or a requirement/criterion/evidence identifier is
  protected. It must appear verbatim in the compact text.
- `check_preservation(original, compact)` returns **heuristic diagnostics**: changed structured
  JSON or fenced code, lost inline code, identifiers, numbers, path tokens, negations,
  restrictions, markers, and rewritten protected sentences. An empty result means no rule
  fired; it is **never** proof of equivalence.
- `apply_profile(channel, original, compact)` returns `{source_sha256, profile, text,
  diagnostics}`. It uses the compact text only on an allowed channel with no diagnostics; in any
  other case, including doubt, it returns the original. It does not raise for a lossy rewrite.

Limits: regular expressions do not understand meaning. A compact text that keeps every protected
sentence can still mislead through what it adds or reorders, and the protected-sentence
classifier can miss an action or a risk phrased in words it does not list. That is why
authoritative channels never use compact text at all.

**No savings are claimed.** `metrics.measure_text()` reports `utf8_bytes` and `unicode_chars`
labelled "not tokens". Tokens are recorded only from provider reports (§3.4).

### Benchmark plan (NOT_IMPLEMENTED)

1. Fixed task set: the three fixtures × five roles, plus 20 recorded inter-agent messages.
2. Arms: normal profile vs compact profile; same model, temperature, skills and inputs.
3. Measure provider-reported input, output, cache-read and cache-creation tokens, tool calls,
   latency, and the diagnostics of every compact output.
4. Quality gate: compact arm must have zero diagnostics and equal evidence results.
5. Report medians and spread over ≥ 5 runs per cell; publish raw `factory.usage/v1` records.
   Only then state a percentage, with its revision and date.

## 8. Provider adapters (all offline; nothing is written or sent)

Every manifest reports bytes in `utf8_bytes`, never tokens:
`selected` (whole skill files chosen, the budget figure), `delivered` (skill body text placed in
model context by the Factory), `materialized` (skill files prepared for native loading, loaded
only if the model chooses), `duplicated` (body text both delivered and materialized) and
`duplicated_skills`.

| Adapter | Output | Limitations | Status |
|---|---|---|---|
| `claude` | `.claude/skills/<id>/SKILL.md` bytes (approved bytes), manifest with sha256, `system_append` with the Factory policy block and the bodies of mandatory skills | Native skills load at the model's discretion, so mandatory skills are also injected; that duplication is reported. Not materialized into any workspace; user and global configuration untouched. Recommend `disableSkillShellExecution`. Native loading in Claude Code base-action not validated | IMPLEMENTED_OFFLINE / NOT_EXERCISED |
| `chat` (DeepSeek, MiMo via OpenCode Go) | OpenAI-compatible `messages`: system = Factory policy + each selected skill once; user = `<specification>` (canonical JSON, `<` as `<`), `<project_context>`, `<untrusted_content>` (`& < >` entity-escaped); `context_bytes` of both messages | Always costs input bytes; no on-demand loading. Delimiters reduce, but do not prevent, prompt injection | IMPLEMENTED_OFFLINE / NOT_EXERCISED |
| `codex` | `## Review guidelines` section text for `AGENTS.md` with the selected skills, all of which declare `codex-review`; `native_skills: []` | Review instructions, not native skills. Codex Cloud loading local skills is not assumed. `AGENTS.md` is a protected path: only a human PR may change it | IMPLEMENTED_OFFLINE / NOT_EXERCISED |

Adapter choice comes from the provider in the project roster: `anthropic` → claude,
`opencode` → chat, `openai` → codex. Another provider has no adapter: mandatory skills block.

## 9. Security controls

| Threat | Control | Test |
|---|---|---|
| Forged or edited selection | closed selection schema; recomputation from trusted inputs; exact canonical comparison; `render()` never takes a selection as input | `SelectionVerificationTests` (7 tests) |
| Path traversal, absolute or external paths | `path_is_safe`, no wildcards, flat `.md` files under `skills/<id>/<version>/`, `realpath` containment | `test_unsafe_paths_refused`, `test_non_markdown_file_refused` |
| Windows path aliasing | segments ending in `.`, device names (`nul`, `con`, `com1`…) refused; spaces, `:`, `~`, `\` outside the allowed set; protected-path matching case-insensitive | `test_windows_aliases_refused`, `test_spec_scope_cannot_target_protected_paths` |
| Symlinks and junctions | `lstat` on every path component; reparse-point attribute on Windows; `O_NOFOLLOW` where available | `test_junction_directory_refused` (ran); `test_symlinked_skill_file_refused` (**skipped** on this host; must run on Ubuntu) |
| File or manifest tampering | registry digest pinned in `trust.py`; per-file sha256 and size; licence files hashed | `test_untrusted_digest_refused`, `test_tampered_skill_bytes_refused`, `test_tampered_licence_file_refused` |
| In-memory tampering after load | entries, documents, content and skill maps are recursively read-only; `verify_integrity()` re-hashes before every selection; `approved_bytes()` re-hashes on every use | `ImmutabilityTests` (4 tests) |
| Planted files or skills | directory inventory: any unlisted entry refuses the catalog | `test_planted_files_and_directories_refused` |
| Duplicate ids / keys | `unique_key` on ids; duplicate JSON keys rejected | `test_duplicate_id_refused`, `test_duplicate_json_key_refused` |
| Unauthorized versions | recomputed selection must match exactly | `test_forgeries_refused_for_the_expected_reason` (version) |
| Circular dependencies, conflicts | DFS cycle check; symmetric conflicts; requires ∩ conflicts = ∅ | `test_dependency_rules`, `SelectionRuleTests` |
| Unknown metadata | closed schemas; frontmatter keys limited to `name`, `description`, `license` | `test_client_approved_flag_is_unknown_metadata`, `test_content_lint` |
| Capabilities not granted | closed capability enum; per-role grants | `test_unknown_capability_refused`, `test_capability_filter_on_optional` |
| Undeliverable skills | delivery gate per adapter; mandatory blocks, optional rejected with reason | `test_mandatory_undeliverable_blocks`, `test_optional_undeliverable_rejected_with_reason`, `test_codex_receives_only_deliverable_skills` |
| Wrong role or phase | five allowed pairs; optional binding to governance state | `RolePhaseTests` |
| Size or budget excess | 12 KiB per file, `max_context_bytes`, role budgets, block without truncation | `test_oversized_skill_refused`, `test_mandatory_over_budget_blocks_without_truncation` |
| Core policy substitution | client config closed; cannot disable mandatory or raise budgets; lint refuses override phrases and prompt delimiters | `test_client_config_refusals`, `test_client_cannot_disable_mandatory_skill`, `test_content_lint` |
| Candidate impersonating an approved skill or editing agent instructions | engine reads only the trusted catalog; `verify_materialized`; Core policy v2 protects `factory_skills/**`, agent instruction files at any depth and `.gitattributes` | `test_candidate_cannot_impersonate_approved_skill`, `test_candidate_paths_protected`, `CorePolicyTests` |
| Executable content | ASCII-only text, no `!` command injection, no URLs, no install or download commands, no credential variable names, no `.github/` or `.factory/` paths; nothing is ever executed | `test_content_lint`, `test_no_side_effects_and_contracts_preserved` |

### Catalog directory trust and filesystem races

The catalog directory is trusted Core code: it must be owned and writable only by the trusted
maintainer or the read-only checkout of the runner. The loader checks every path component with
`lstat` and then opens the file; between the two an attacker with write access to the directory
could swap a file or a link (a time-of-check/time-of-use race). The consequence is bounded: the
bytes actually read are hashed and must equal the registry hash, so a swap can only make loading
fail or yield the approved bytes. It cannot inject other content. A race on `registry.json`
itself is bounded the same way by the trusted digest. No sandbox is added in this phase.

## 10. External skill intake policy

Nothing external is discovered or installed in this phase. A future external skill enters only by
a human pull request to the Core catalog with: licence compatible with redistribution and kept
with the files; upstream repository, full revision SHA and blob SHA; full human review of the
text and a diff on every update; the content lint passing; no scripts, hooks, plugins, installers
or commands; a new registry digest approved explicitly by a human. Autonomous installation is
never allowed.

## 11. Status matrix

| Item | Status |
|---|---|
| Registry contract, safe loader, lint, frozen data, integrity re-check | IMPLEMENTED_OFFLINE |
| Selector, role/phase pairs, delivery gate, client config, budget rules | IMPLEMENTED_OFFLINE |
| Selection verification by recomputation | IMPLEMENTED_OFFLINE |
| Eight skills | IMPLEMENTED_OFFLINE; candidate texts, digest pending human approval |
| Claude, chat and Codex adapters | IMPLEMENTED_OFFLINE; NOT_EXERCISED with any provider |
| Communication profiles and diagnostics | IMPLEMENTED_OFFLINE (heuristic) |
| Binding to governance task state | IMPLEMENTED_OFFLINE as an optional input; the trusted state source is BLOCKED (FACTORY-CLOUD-06 persists no state yet) |
| Usage contract | NOT_EXERCISED (no provider reports yet) |
| Real benchmark | NOT_IMPLEMENTED |
| Materialization into client repositories, `AGENTS.md` sections | NOT_IMPLEMENTED (by decision) |
| Native loading in Claude Code base-action, Codex review guidelines | BLOCKED (needs real runs, FACTORY-CLOUD-06) |
| Hash check before each real agent invocation | BLOCKED (FACTORY-CLOUD-06) |
| Symlink refusal on a host that permits symlinks | NOT_EXERCISED (skipped on Windows; must run on Ubuntu) |
| Persistent semantic agent memory | Out of scope by decision (no Engram, no Codebase Memory) |

## 12. Differences from the local design

- JSON registry (`catalog/registry.json`) instead of `skills/registry.yml`: no YAML parser, and
  the same canonical digest as governance.
- Budgets in UTF-8 bytes, not tokens: no tokenizer offline.
- The client may disable only optional skills; mandatory ones cannot be disabled.
- The lint forbids credential variable names and Factory control paths, not the words "secret"
  or "token", which secure-coding guidance needs.
- Skill text is ASCII-only (blocks invisible characters and homoglyphs); non-English skills would
  need a policy change.
- `reviewed_by`/`reviewed_at` are not stored per skill; approval is the pinned registry digest.
- Grill Me is an architect skill only (the design listed the developer).

## 13. Residual risks

- Skill instructions cannot enforce anything; a model may ignore them. Enforcement stays external.
- Communication diagnostics are lexical. They can miss a changed meaning; authoritative channels
  therefore never use compact text.
- The prompt-injection lint is a pattern list; it can be evaded. Human review remains the control.
- Core policy v2 changed the governance policy digest; every authorization bound to v1 is invalid
  and client Project Contracts must list the new protected paths.
- The `.gitattributes` rule `factory_skills/catalog/** -text` keeps hashed bytes identical across
  platforms; a checkout that ignores it fails closed (CR refused, hash mismatch).
- The symlink test is skipped on this Windows host. Symlinks are refused by the same `lstat`
  check that refused the junction, but that path has not run here and is not reported as PASS.
- Filesystem races on the catalog directory are bounded by hashing (§9) but not prevented.
- Caveman name: used only to identify the upstream work (`TRADEMARKS.md` permits nominative use).
- Agent Skills and Claude Code documentation have no version markers; later changes are not tracked.

## 14. Verification

    python -B -m unittest discover -s tests -v
    python -B -m factory_skills validate                      # refuses: no approved digest
    python -B -m factory_skills --offline-candidate validate
    python -B -m factory_skills --offline-candidate select tests/fixtures/governance/web-portal/project.json tests/fixtures/governance/web-portal/spec.json developer implementation
    python -B -m factory_skills --offline-candidate render tests/fixtures/governance/web-portal/project.json tests/fixtures/governance/web-portal/spec.json reviewer review

Changing a skill: write the new text, update `registry.json` with the new sha256 and byte count,
compute `python -B -m factory_governance digest factory_skills/catalog/registry.json`, set it as
`CANDIDATE_REGISTRY_DIGEST`, and submit it for explicit human approval. Only a human sets
`APPROVED_REGISTRY_DIGEST`.

## 15. FACTORY-CORE-05C audit fixes

| Fix | Finding | Change | Regression tests |
|---|---|---|---|
| FIX-01 | `verify_selection()` accepted a forged selection (for example `selected: []`) once its digest was recomputed | Closed selection schema; verification recomputes from trusted inputs and compares canonically; `render()` recomputes and refuses a differing `expected_selection` | `SelectionVerificationTests`: reported case, drop mandatory, mandatory false, role, phase, profile, provider, adapter, budget, unauthorized skill, rejected list and reason, trust, version, unknown/missing fields, other project or spec, render refusal |
| FIX-02 | Skills Engine paths were not in Core `protected_paths` | Core policy v2 (`factory_governance/policy.py`): adds `factory_skills/**`, `.agents/**`, `.codex/**`, `**/.claude/**`, `**/.agents/**`, `**/.codex/**`, `**/AGENTS.md`, `**/CLAUDE.md`, `**/SKILL.md`, `.gitattributes`, `**/.gitattributes`, `.gitmodules`; protected matching case-insensitive; `path_is_safe` refuses trailing-dot segments and Windows device names. Every v1 entry kept. Fixture Project Contracts list the new paths | `CorePolicyTests` (6 tests), `test_candidate_paths_protected` |
| FIX-03 | `check_preservation()` accepted inverted operations and a downgraded risk | Protected sentences must stay verbatim; more normal-only channels; `apply_profile()` falls back to the original; diagnostics documented as heuristics; caveman text states the original is the source of truth. Also fixed: a number before a full stop was not counted | `CommunicationTests` (6 tests) including both reported cases |
| FIX-04 | Selection ignored the adapter; Codex listed caveman without receiving it | Delivery gate per adapter (mandatory blocks, optional rejected with reason); byte accounting selected/delivered/materialized/duplicated | `test_mandatory_undeliverable_blocks`, `test_optional_undeliverable_rejected_with_reason`, `test_codex_receives_only_deliverable_skills`, `test_claude_adapter_and_byte_accounting`, `test_chat_adapter_separates_blocks_and_dedups` |
| FIX-05 | Any role could be prepared for any phase | Five allowed pairs; optional `task_state` must match `PHASE_OF_STATE`, which now lists only states where an agent acts next; registry scopes validated | `RolePhaseTests` (3 tests), `test_role_phase_scope_rules` |
| FIX-06 | Frozen dataclasses held mutable dicts | Recursive read-only views; integrity re-check before selection; hash re-check on every byte use | `ImmutabilityTests` (4 tests) |
| FIX-07 | Skill texts | secure-coding: idempotency, concurrency, atomicity, money, replay, context-dependent output encoding. security-audit: reviewer vs auditor, BLOCK auditor-only, valid JSON example with `result` as in `factory.evidence/v1`. asdd: exact `factory.spec/v1` fields, architect only. tdd: independence, infrastructure error is not RED. caveman: FIX-03 rules. grill-me: architect only. find-skills: specification and implementation only | `SkillTextTests` (5 tests) |
