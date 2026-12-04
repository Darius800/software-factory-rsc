# Installation

The Core runtime verification action (`factory-engine`) checks the exact
runtime bytes before use. Production activation remains NO-GO until a
deployment produces its own evidence.

If the Core repository is private, grant the client access to its action in
the Core repository's Actions settings. Pin `example-owner/software-factory/.github/actions/factory-engine`
to a reviewed full commit SHA. Pass the same SHA as `core-sha` and the reviewed
SHA-256 of `.github/actions/factory-engine/MANIFEST.v1.sha256` as
`manifest-sha256`. Use `permissions: {}` for a job that only verifies the
runtime. The action verifies the seven runtime packages, including the Skills
catalog and security rules, before returning `runtime-root`.

Update or roll back by changing all three pins in one reviewed commit. Preserve
the durable state ref across changes. Verify compatibility before re-enabling
tasks. Keep the historical portability action pinned independently.

## Provider setup for the Sandbox

In Core's Actions secrets, the owner sets
`CLAUDE_CODE_OAUTH_TOKEN` from the existing Claude subscription and
`OPENCODE_API_KEY` from the existing OpenCode Go subscription. Pass those
secrets explicitly to their respective inference jobs once those jobs are
available. The Claude job receives only the Claude secret. OpenCode Tester and
Auditor jobs receive only the OpenCode secret. Keep Anthropic Extra Usage off
and `ANTHROPIC_API_KEY` unset. The OpenCode usage gate requires every window to
be below 85% and the configured model to be listed before inference.

Generate the Claude OAuth token using `claude setup-token` in a private
terminal under the existing subscription. Use the existing OpenCode Go
workspace key. Enter each secret at the GitHub CLI prompt.

```powershell
gh secret set CLAUDE_CODE_OAUTH_TOKEN --repo example-owner/software-factory
gh secret set OPENCODE_API_KEY --repo example-owner/software-factory
```

The default roster is DeepSeek V4.1 Flash for Tester, Claude Sonnet for
Developer, Codex Cloud for Reviewer and MiMo V2.6 Pro for independent Auditor.
Use `mimo-v2.6-pro` with the Go API and `opencode-go/mimo-v2.6-pro` in
OpenCode. Keep Go on the existing allowance with paid overflow disabled.
An unavailable model, unavailable quota, or refused request stops the
invocation. No billable fallback is configured.

## Auditor accreditation

The engine accredits its Auditor with `.github/workflows/factory-provider-accreditation.yml`:

- It uses only the synthetic records of `tests/evaluate_auditor.py`.
- It checks quota and the exact model before inference.
- Only the repository owner can start it, by a manual dispatch on `main`.
- Its job runs in the protected environment `auditor-accreditation`. Configure
  that environment with the owner as required reviewer, without admin bypass,
  and with `main` as the only deployment branch. Store `OPENCODE_API_KEY` as a
  secret of that environment, not as a repository secret:
  `gh secret set OPENCODE_API_KEY --repo example-owner/software-factory --env auditor-accreditation`.
- It consumes included OpenCode Go quota. Each run waits for the owner's
  approval in the environment. Run it only with the owner's explicit
  authorization.

After a successful run, record its run ID, job ID and head SHA in
`docs/pilot/auditor-accreditation.json` with a reviewed pull request.

In the private-project context, the controller accepts only that owner
dispatch run of the engine repository on `main`. The file shipped here
records `mimo-v2.6-pro` accredited by run 47299877448, job 144928473427, at
head `a92c31ccb83ec23a02dbba67d27e02916faa323b`: an owner dispatch on `main`,
attempt 1, with all four cases passed. Without a receipt that matches such a
run, the Auditor stage, and the `authorize` stage that checks it, stay
NOT_READY.

Require all four cases to pass. The Auditor must cite the records establishing
an authorization defect, contradictory evidence and a manipulated attestation,
and accept a clean control. Record the observed result before accrediting the
Auditor. Model listing and offline tests alone do not establish accreditation.

## Codex review

Use the official Codex GitHub integration for the Sandbox. Review an
actual candidate PR after publication and record the completed review for its
exact SHA. Provider billing and included-quota balances are owner-verified;
they are not independently queryable from the Core GitHub token.
