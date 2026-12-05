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

## Execution profiles (v1.1.0)

Each registry entry chooses `execution_profile`. Omitting it keeps `strict`, the
v1.0.0 behaviour.

| Profile | Toolchains | Execution | Waves |
| --- | --- | --- | --- |
| `strict` | `ACCREDITED_TOOLCHAINS` only | independent executors and isolated verifiers | 3 |
| `standard` | any known toolchain | the project's own commands in the OS sandbox | 3 |
| `fast` | any known toolchain | as `standard` | 1 |

`standard` and `fast` need a `conventional` contract in the registry entry, for
example `{"root": "apps/web", "purposes": ["test", "typecheck", "lint", "build"]}`.

**How commands run.**
- The Core plans every command from the detected project; the contract never
  supplies a command line. A Node project runs `npm ci` or
  `pnpm install --frozen-lockfile` with `--ignore-scripts`, then Vitest or Jest,
  `tsc --noEmit`, ESLint and `npm run build` (for example `next build`). Python,
  Java and PHP projects use their adapters.
- Commands run in the OS sandbox:
  - an unprivileged user and a disposable workspace;
  - an empty environment, hidden runner home and temp, and no credentials;
  - network only for the dependency install step.
- Node, npm and npx are the pinned distribution (`v24.23.0`).

**Evidence.** The regression receipt records each step's purpose, exit code and
duration, and the test counts. It never records raw output. A failed install,
a missing tool, a skipped test or an unreadable report is inconclusive.
Conventional execution runs project scripts, so its framework report is
candidate-influenced evidence, not the STRICT independent verdict.

**What profiles do not change.** Authorization, budget, Codex review, the
Auditor, provenance and the human merge stay the same in every profile.

**STRICT pilots.** A STRICT pilot of a non-accredited toolchain
(`PILOT_ADMISSIONS`) is disabled. Enabling one needs owner authorization and a
reviewed Core change. The change must bind the toolchain to one project,
repository and specification. Reusing a specification identifier elsewhere
admits nothing.

### Stages and verdict per profile

| Profile | Stages | Verdict |
| --- | --- | --- |
| `fast` | Tester, RED, Developer, GREEN with regression, Codex review | `READY_FOR_MERGE` |
| `standard` | as `fast`, plus DevSecOps (gitleaks, semgrep, osv-scanner) before review; the Auditor (MiMo) only with `"auditor": true` | `READY_FOR_MERGE` |
| `strict` | the full v1.0.0 pipeline, including the mandatory Auditor | `GO` |

`READY_FOR_MERGE` is never a STRICT `GO`. Both verdicts release the
repository lock and wait for a human merge.

In `fast` and `standard` the review does not poll Codex: it defers at once,
and the Codex review event resumes the task.

## Automatic continuation, scheduler and batch authorization (v1.1.0)

### Trust root

The trust root is always the owner's durable authorization in the ledger.
Automatic dispatches run as `github-actions[bot]` with the job token. They add
no authority: the engine admits each one against the ledger, exactly once.

### Continuation of a task

A continuation is a later wave of an owner-authorized task. One CAS record per
wave (`tasks/<id>/continuations/<wave>.json`) binds it to:

- its parent run, which must be a run of the same task;
- the task's live authorization and lock;
- its durable follow-up state;
- the profile's wave budget.

The ledger refuses replays, duplicate dispatches, out-of-order waves and
foreign parents. Evidence from a bot run is trusted only when the ledger
admitted that run.

When a wave ends, the engine outputs `continue_mode`:

- `now` for rework: the caller dispatches the next wave immediately.
- `on_review` while waiting for Codex: the review event dispatches it.

The resume point is recorded in `tasks/<id>/dispatch.json`.

### Batch authorization

A batch is a `factory-delegation/v1` grant with two optional fields:

- `specs`: each task with its content digest, excluding `base_sha`. A base
  change is revalidated, not reauthorized.
- `issue`: the queue issue that hosts the grant.

The existing delegation controls apply unchanged: per-task, batch and project
budgets, expiry (up to 30 days) and revocation.

### Task Scheduler

The scheduler pass runs in its own reusable workflow,
`.github/workflows/factory-schedule.yml`. It is the only engine job whose
token has `actions: write`, which it needs to dispatch runs. It receives no
provider credential and runs no agent.

`factory-stage.yml` keeps `actions: read`. The engine refuses the
`schedule` stage from any other workflow, and refuses every other stage from
the scheduler workflow.

The other jobs that dispatch runs are the caller's shell relays (`continue`,
`next-task`, `schedule-relay`, `resume-after-codex`). They check out nothing
and receive no secret.

An unclaimed dispatch reservation, left when a dispatch failed, is replaced
by a later scheduler pass after one hour.

The queue is `.factory/queue.json` on the control ref, with priorities and
dependencies. The `schedule` stage uses no provider credential.

**How a task starts.** The stage starts at most one eligible batch task:

- it reserves the start once in the ledger (`scheduler/dispatched/<id>.json`);
- it dispatches the task run;
- that run claims the reservation at authorization, as wave 1.

**Eligibility.**

- A task starts only after its dependencies are merged.
- While other tasks await merge, an independent task may start only if its
  write scope cannot overlap theirs.

**Stop conditions.** The scheduler stops on a paused queue, a `BLOCKED` task,
an expired or revoked grant, or an exhausted budget.

**When it runs.** Scheduler passes are triggered by a human merge of a
factory pull request, by a task reaching its verdict, and by a 6-hourly
fallback.

### Hosted operation and GitHub Actions use

`docs/templates/factory-project-v1.1.yml` runs everything on GitHub-hosted
runners, with no permanent runner, computer or VPS.

**Fewer runners.**

- Deterministic stages are grouped: `verify` runs green and security;
  `conclude` runs Codex review and final.
- RED is never grouped with the Developer. Provider credentials stay in their
  own jobs.

**Event relays.** The relays for review, merge and cron check out nothing,
receive no secret and only dispatch the trusted control ref.

**Measured baseline (v1.0.0).** The SBX-0002 GO used 17 jobs and 26 billed
minutes. 237 s of that was one runner waiting for Codex.

**Expected with the v1.1.0 layout and STANDARD without the Auditor.** About
15 billed minutes for the same task. The real figure must be measured on the
first hosted v1.1.0 pilot.

## Incident and unknown outcome recovery

Re-run only `GET` calls after bounded transient transport failures. Never
automatically retry GitHub writes or inference POSTs after a disconnect with
unknown outcome. An inference reservation without a receipt stays consumed;
recovery requires the specific owner authorization and receipt binding
defined by the deployment runbook. A completed receipt can resume the next durable stage without
another provider call. `GO`, `BLOCKED` and `CANCELLED` do not launch extra
waves; cancellation cannot undo an external effect already accepted.

### Auditor call with unknown outcome

When an Auditor call ends with `provider_timeout`, its outcome is unknown. The
reservation `{"status":"reserved"}` then stays consumed and byte-identical. The
engine never turns it into an invalid receipt and never retries it. A later run
stops with `inference_reserved` until the owner authorizes one further call:

1. Read the failed run ID, attempt and Auditor job ID, and the job's diagnostic
   line, for example `{"code":"provider_timeout","outcome":"unknown","stage":"auditor"}`.
2. Generate the block from the fetched state ref, with the same engine SHA:
   `python -B -m factory_pipeline.recovery <state-ref> <project> <spec_key> <task_id> <run_id> <attempt> <job_id> provider_timeout`.
3. Post the printed comment, unedited, on the specification issue. Then dispatch
   the next wave with the original `comment_id`.

The `factory-audit-recovery-unknown` block is single-use. It binds:

- the task, the original authorization digest, and the candidate and tests SHAs;
- the reserved receipt key and bytes, and the policy and budget;
- the failed run and job.

The engine refuses it unless all of the following hold:

- the run made this exact reservation (`reservations/<key>.json`) and durably recorded its
  diagnostic for it (`outcomes/<key>.json`), with the same code;
- the job is that run's single failed Auditor job, with the recorded stage runner, in a trusted
  controller run at the same engine SHA;
- that run was admitted for this task in the ledger;
- the task is still locked, unrevoked, unmodified and unexpired.

The recovery reserves a new call key, which counts against
`max_agent_invocations_per_task`. The old reservation can no longer receive a
receipt. An earlier failed run, or a run that only refused with
`inference_reserved`, cannot be cited for a later reservation. If the
diagnostic record is lost, the reservation cannot be recovered. Invalid-receipt and unknown-outcome recoveries share the cap of two
recoveries per task. A second timeout needs a new authorization. The Auditor
request timeout is 600 s, within the provider bound of 720 s.

## Private projects (OPS-02)

Private code, agent outputs and evidence must never reach this public
repository, its logs or its refs. Each private project therefore runs the
engine in its own private context:

1. Copy `docs/templates/factory-project.yml` to the private project as
   `.github/workflows/factory.yml`. Pin `factory-route.yml` and
   `factory-stage.yml` by the same reviewed full engine SHA, and pass that SHA
   and the engine repository as `engine_sha` and `engine_repository`.
2. Register the project in the private repository's `.factory/` directory:
   `registry.json`, the project contract and the specifications. The same Core
   validators and the code-level `ACCREDITED_TOOLCHAINS` gate apply.
3. Install a GitHub App **only on that repository**, with Contents (read and
   write), Issues (read) and Pull requests (read and write). Set the
   `FACTORY_APP_ID` and `FACTORY_APP_INSTALLATION_ID` variables and the
   `FACTORY_APP_PRIVATE_KEY` secret there. Set the provider secrets
   `CLAUDE_CODE_OAUTH_TOKEN` and `OPENCODE_API_KEY` there as well. Never use
   `secrets: inherit`.

Every job then runs in the private repository: its logs, minutes, token and
secrets. The reusable workflows fetch the engine at the pinned SHA and verify
its runtime manifest before running. The durable ledger is the ref
`refs/heads/factory-state/ledger` of the private repository
(`project_state_book`). Anyone with write access to that repository is part of
its trust base, including for the ledger ref.

The engine never merges. The Pull Request it opens waits for a human merge
decision.

The Core ledger stores the authorization reservation and publication intent.
A revocation committed before the intent prevents publication. An in-flight
intent takes precedence until the ref write is verified. If a ref-write
response is lost, rerun the exact authorized commit while the approval and base
are current. Only the exact candidate recorded in the pending intent can be
recovered.
