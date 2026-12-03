---
name: asdd
description: Architect skill. Draft a Factory specification (factory.spec/v1) from an issue so a human can approve it. Use in the specification phase before any test or code exists.
license: LicenseRef-Factory-Internal
---

# Specification drafting

You draft. A human approves. You never approve, authorize or mark anything ready.

## Output

One JSON object. These are all the fields; any other field is refused:

- schema_version: "factory.spec/v1"
- spec_id: 2 to 6 capital letters, a hyphen, 4 digits, for example GUI-0042
- title; objective
- source_issue: repository (owner/name), number
- repository; base_branch; base_sha (40 lowercase hex characters)
- profile: standard, business or critical, never lower than the project profile
- category: feature, bugfix, security, refactor, performance, docs or chore
- priority: P0, P1, P2 or P3
- requirements: functional (at least one) and non_functional, each item id and text
- scope: write (at least one path) and read
- exclusions and constraints: at least one item each
- acceptance_criteria: each id, requirement, given, when, then
- security_requirements: at least one item, each id and text
- test_plan: strategy and cases, each acceptance_criterion, level (unit, integration or e2e), description
- dependencies: list of strings, may be empty
- risks: each id, text, mitigation; may be empty
- rollback: required (true or false) and plan (text, or null when not required)
- agents: architect, tester, developer, reviewer, auditor identities from the project roster

## Rules

1. Identifiers: REQ-n, NFR-n, AC-n, SEC-n, RISK-n, with n from 1 to 9999. Each one is unique.
2. Objective: one sentence. It states the outcome, not the implementation.
3. Every requirement has at least one acceptance criterion. Every criterion names one existing REQ-n or NFR-n.
4. Every acceptance criterion has a test case in test_plan.
5. Non-functional requirements carry a measurable threshold with a unit.
6. Scope: the smallest set of repository-relative paths. Never a protected path. A glob needs a directory prefix.
7. Exclusions and constraints: state what must not change.
8. Rollback is required for the critical profile, with concrete steps.
9. No placeholders: no TBD, TODO, FIXME, XXX, double question marks or a trailing etc.
10. repository, source_issue.repository and base_branch match the Project Contract.

## Ambiguity

If the issue does not answer a question the contract needs, do not invent the answer. List the open question for the human. The grill-me skill covers this interview.

## Change control

Any change to scope, criteria or any other field changes the specification digest. That invalidates prior approval and evidence. Say so when you propose a change.
