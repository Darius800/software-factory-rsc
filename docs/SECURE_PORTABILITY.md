# FACTORY-CORE-03A/03B — Secure portability (PORT-03..06)

Status: implemented and validated offline. PORT-03..06 are **NOT_EXERCISED**
until a real GitHub Actions run succeeds.

## Components

| File | Purpose |
|------|---------|
| `.github/workflows/secure-portability.yml` | Reusable workflow: workflow identity, PORT-03, PORT-04 |
| `.github/actions/factory-core/` | Composite action distributing the Python core (PORT-05) |
| `.github/actions/factory-core/MANIFEST.sha256` | File manifest of the component (PORT-06) |
| `.github/actionlint.yaml` | Scoped ignore for the `job.workflow_*` false positive of actionlint 1.7.12 |
| `tests/test_integrity.py` | Offline tests, negative cases and regressions |

`portability.yml` (PORT-01/02) is unchanged.

## Workflow identity

Each Core job requires non-empty `job.workflow_sha`, `job.workflow_repository`
and `job.workflow_file_path`, and checks:
`workflow_sha == inputs.factory_sha` (40 hex), repository `example-owner/software-factory`,
path `.github/workflows/secure-portability.yml`, caller `example-owner/factory-sandbox`.
Any missing or different value fails the job. No OIDC.

## PORT-03 — explicit secrets

The caller passes only `SF_PORT_PASSED` (never `secrets: inherit`). The Core
declares `SF_PORT_UNPASSED` as optional and requires it to be empty. A caller-side
precheck proves both secrets exist in the caller. Only presence booleans are logged.

## PORT-04 — minimal permissions

- Static: caller grants `contents: read`; the Core job declares `contents: read`.
  No job grants any write permission.
- Effective read: `actions/checkout` v5.0.1 of the caller repository.
- Effective push denial: the same token gets HTTP 200 on
  `info/refs?service=git-upload-pack` and HTTP 403 on `git-receive-pack`.
  **Scope:** this proves those two concrete git operations only. It does not
  enumerate every capability of the token (REST/GraphQL writes, other scopes).
- Credential persistence, per `src/git-auth-helper.ts` at checkout
  `93cb6efe18208431cddfb8368fd83d5badbf9bfd`: checks local and global git config
  for `extraheader`, `credential`, `insteadOf`, `includeIf`, `sshCommand`;
  `~/.git-credentials`; auth text in `.git`; the token value in `.git`,
  `~/.gitconfig` and `RUNNER_TEMP`; and leftover temporary `.gitconfig` or
  `*_known_hosts` in `RUNNER_TEMP`. Nothing is printed except the check result.

## PORT-05 — distribution

The client job calls `example-owner/software-factory/.github/actions/factory-core@<SHA>`.
The runner downloads the action with its files under the Core *Actions → Access*
setting (`access_level: user`). No PAT, no cross-repo `GITHUB_TOKEN`, no checkout
of the Core. The module runs from `$GITHUB_ACTION_PATH`.

The action checks that `$GITHUB_ACTION_PATH` ends with
`_actions/example-owner/software-factory/<authorized-sha>/.github/actions/factory-core`
(mandatory). `github.action_ref` / `github.action_repository` are enforced
only when non-empty, because they can be empty inside composite actions.

## PORT-06 — integrity

Trust anchors live in the caller and change only by human-reviewed PR:
the full SHA in `uses:`/`authorized-sha`, and `expected-manifest-sha256`.
The digest is an **approved reference**. Never update it to make a run pass:
a mismatch means stop, review the component diff, and re-approve explicitly.

Rejected: modified file, unlisted file (incl. `__pycache__`), missing file,
regenerated manifest, untrusted digest, unauthorized SHA, symlink, path traversal.
`FACTORY_CORE_OK` is emitted only by a final step that requires the outputs of
location, integrity, module and negative-test steps. A manifest proves file
identity with a reference. It does **not** attest the authenticity of test results.

Rebuild (only when the component is intentionally changed, then re-approve):

    python -B -E -s .github/actions/factory-core/factory_core/integrity.py build .github/actions/factory-core > .github/actions/factory-core/MANIFEST.sha256

## Fictitious secrets (Sandbox only, configure at publication time)

| Name | Passed to Core | Value |
|------|----------------|-------|
| `SF_PORT_PASSED` | yes, explicitly | random throwaway string |
| `SF_PORT_UNPASSED` | no | different random throwaway string |

## Publication procedure

Approved manifest digest: each deployment records the reviewed
`sha256sum .github/actions/factory-core/MANIFEST.sha256` value before step 1.

Step 1 — Core (`example-owner/software-factory`, `main`):

1. `python -B -m unittest discover -s tests` must pass.
2. `sha256sum .github/actions/factory-core/MANIFEST.sha256` must equal the
   approved digest. If not: stop (NO-GO).
3. Commit, push. Record `CORE_SHA=$(git rev-parse HEAD)` (40 hex).
4. `git ls-tree -r "$CORE_SHA" .github/actions/factory-core` and
   `git show "$CORE_SHA:.github/actions/factory-core/MANIFEST.sha256" | sha256sum`
   must still give the approved digest.

Step 2 — Sandbox (`example-owner/factory-sandbox`, `main`):

1. Configure secrets `SF_PORT_PASSED` and `SF_PORT_UNPASSED`.
2. `sed -i "s/CORE_SHA_PLACEHOLDER/$CORE_SHA/g" .github/workflows/secure-portability-test.yml`
3. `grep -c CORE_SHA_PLACEHOLDER .github/workflows/secure-portability-test.yml` = 0,
   and `grep -c "$CORE_SHA"` = 5 (4 references + header comment).
4. Run actionlint. All `uses:` must be `@<40 hex>`.
5. Commit, push. The push triggers the run.

Mark PORT-03..06 as PASS only after the `verify` job prints all four PASS lines.
