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

Accreditation harnesses that call providers are deployment material and are
not part of this repository. A deployment accredits its Auditor with
synthetic records only, after checking quota and exact model availability
before each inference, and records the result in
`docs/pilot/auditor-accreditation.json`. The file shipped here is a
placeholder that never matches a real run, so the Auditor stage stays
NOT_READY until a deployment replaces it.

Require all four cases to pass. The Auditor must cite the records establishing
an authorization defect, contradictory evidence and a manipulated attestation,
and accept a clean control. Record the observed result before accrediting the
Auditor. Model listing and offline tests alone do not establish accreditation.

## Codex review

Use the official Codex GitHub integration for the Sandbox. Review an
actual candidate PR after publication and record the completed review for its
exact SHA. Provider billing and included-quota balances are owner-verified;
they are not independently queryable from the Core GitHub token.
