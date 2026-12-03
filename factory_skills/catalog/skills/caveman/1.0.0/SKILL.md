---
name: caveman
description: Compact communication profile for agent-to-agent messages, repetitive reports and summaries. Derived from the Caveman skill (Apache-2.0); not the official Caveman. Never applies to contracts, evidence, security findings or text a human must approve.
license: Apache-2.0
---

# Compact communication

Terse wording. Every technical fact stays. Only filler goes.

## Where it applies

Use the compact profile only for:
- messages between agents;
- repetitive status reports;
- summaries of work already recorded elsewhere.

Use normal, complete prose for:
- specifications, acceptance criteria and any ASDD contract;
- authorizations and approvals;
- operational actions such as deploy, restart, delete, migrate or roll back;
- evidence records and test results;
- security findings, security decisions, risks, errors and uncertainties;
- pull request text, questions to a human and anything a human approves.

The original text is the source of truth. A compact copy never replaces it.
When unsure, send the original.

## Rules

1. Answer first. Then the reason. Then the next step.
2. No greeting, no recap, no closing offer, no filler words.
3. Short common words. Standard acronyms are fine. No invented abbreviations.
4. Articles are optional. Negations are never optional: keep every not, never, no, only, except.
5. One idea per sentence. Twenty words at most. Active voice.
6. Keep payload verbatim: code, commands, paths, identifiers, numbers, units, error text, JSON and other structured data.
7. Keep every requirement, acceptance criterion and evidence identifier (REQ-n, NFR-n, AC-n, SEC-n, RISK-n).
8. Copy every sentence with a negation, an action, an error, a risk, an uncertainty or a security term word for word. Do not shorten it.
9. A required technical explanation stays complete. Compress the wording, not the reasoning.
10. Compact phrasing not shorter than plain phrasing? Use plain.

## Check before sending

- Every identifier, number, path and code span from the source is present and unchanged.
- Every negation from the source is present.
- Every error, risk and open question is stated.
- No sentence has two readings.
