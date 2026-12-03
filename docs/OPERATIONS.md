# Operations

## Trust boundary on GitHub Free

Private repositories on GitHub Free are the supported operating profile.
The owner accepts the residual risk described in [Security boundaries](SECURITY.md).
Native branch protection, Rulesets and their plan-specific HTTP 403 responses
are outside the activation gates. Each deployment collects its own acceptance
evidence with the internal controls described here.

The existing private Core repository can host the controller and its durable
state without an extra repository. `core_state_book` opens a separate Core ref
for each client repository. The controller runs from a reviewed Core commit.
A Core-local job holds `contents: write` for the state ref. Inference
and candidate execution jobs receive zero write permissions and no publisher
credentials. The Core owner, collaborators with Core write or admin access,
installed Apps with Core contents write, and any Core workflows holding that
permission are part of the trust base. Inventory those principals before a
live run. A Core writer can replace state refs on GitHub Free. CAS controls
concurrent controller writes and the nonce ledger detects replay while the
trusted ref is intact.

Cross-repository publication from Core requires a credential scoped to the
Sandbox, since Core's `GITHUB_TOKEN` is scoped to Core. If using a GitHub App,
install it on the Sandbox only. Grant **Contents: read and write** for reading
the base and publishing refs, **Issues: read** for authorization comments, and
**Pull requests: read and write** if the controller opens a PR. Metadata read
is implicit. Grant **Actions: read** only if verifying Sandbox run provenance.
Omit Administration, Workflows, and organization permissions. Mint
repository-scoped installation tokens in trusted jobs. Keep the private key
outside the Sandbox if workflows or collaborators there are outside the trust
base. Contents write is repository-wide and can permit merges at the API
level. The controller must enforce the exact permitted ref and expose no
merge operation. Every Sandbox writer remains trusted for the integrity of
published branches until an independent SHA check at the point of use.

References: [GitHub branch protection](https://docs.github.com/en/rest/branches/branch-protection),
[GITHUB_TOKEN](https://docs.github.com/en/actions/concepts/security/github_token),
[installation token scoping](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app).

## Task lifecycle

Create a Sandbox issue with acceptance criteria and exact permitted paths.
Review the specification, policy and project contract digests at the exact
base SHA. Only the owner can post the corresponding authorization comment.
Compare the active task, consumed nonce and audit chain in durable state before
any side effect. Review evidence against the current candidate SHA. Authorize
a changed scope separately. Stop on cancellation or revoked authorization.
Only the owner decides whether to merge after the final verdict.

## Evidence and limits

This repository ships the engine, its tests and its CI. It ships no operating
evidence. The maintainer's private deployment holds hosted end-to-end evidence
for two standard-library Python tasks only. That evidence is not transferable:
every deployment must produce its own, at its own exact candidate SHAs, before
any production use. Only the `python-unittest` toolchain is admitted
(`ACCREDITED_TOOLCHAINS`); other executors remain experimental.

Delegation scope, atomic quota/nonce/lock reservation, replay prevention, task
separation, expiry and revocation fencing are covered by offline durable-store
tests in this repository. Provider billing and CI minutes are not verified by
these tests; a reservation is not proof of external consumption or cost.

## Incident and unknown outcome recovery

Re-run only `GET` calls after bounded transient transport failures. Never
automatically retry GitHub writes or inference POSTs after a disconnect with
unknown outcome. An inference reservation without a receipt stays consumed;
recovery requires the specific owner authorization and receipt binding
defined by the deployment runbook. A completed receipt can resume the next durable stage without
another provider call. `GO`, `BLOCKED` and `CANCELLED` do not launch extra
waves; cancellation cannot undo an external effect already accepted.

## Hosted controller wiring

The hosted controller, attempt, stage and provider-accreditation workflows are
deployment configuration and are not part of this repository. A deployment
wires `factory_pipeline.cloud` into its own reviewed workflows with the
permission model above: a Core-local job holds `contents: write` for the state
ref, inference and candidate jobs hold no write permissions, and a GitHub App
installed only on the client repository publishes the permitted ref.

The engine reads these deployment settings: the `FACTORY_APP_ID` and
`FACTORY_APP_INSTALLATION_ID` variables and the `FACTORY_APP_PRIVATE_KEY`
secret for the App, and `CLAUDE_CODE_OAUTH_TOKEN` and `OPENCODE_API_KEY` for
providers. Keep the App private key outside both repositories, and configure
provider secrets only for an approved provider run. Repository identities in
the code and fixtures use the placeholder `example-owner`; replace them with
the deployment's reviewed values before use.

The Core ledger stores the authorization reservation and publication intent.
A revocation committed before the intent prevents publication. An in-flight
intent takes precedence until the ref write is verified. If a ref-write
response is lost, rerun the exact authorized commit while the approval and base
are current. Only the exact candidate recorded in the pending intent can be
recovered.
