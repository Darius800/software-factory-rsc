# Security boundaries

The activation decision for any deployment is **NO-GO** until that deployment
produces its own evidence. This repository ships the engine without operating
evidence.

## Authority and state

The governance verifier binds an authorization to the repository, issue,
base SHA, specification, project contract, policy, operations, nonce and
expiry. The GitHub comment verifier checks the configured owner's identity
and the original comment payload. A durable reservation consumes the nonce
and acquires the repository-wide task lock in one ref update. A non-forced
update provides compare-and-swap semantics for concurrent writers. Ref write
access and deletion controls are separate trust requirements.

The owner accepts the residual risk of running private repositories on
GitHub Free without native branch protection or Rulesets. A principal with
repository write access can bypass the controller and directly modify or
delete refs, or merge outside the workflow. The controller's scope checks,
non-forced updates and durable ledger offer limited guarantees within its own
execution path. They do not offer protection equivalent to GitHub-enforced
rules. Inventory write principals and verify credential separation and ref
integrity before live use. A crash between reservation and task transition
still requires recovery evidence.

## Execution evidence

The Linux launcher uses namespaces, an unprivileged identity, resource
limits and a scrubbed environment. Each candidate needs its own CI, oracle
and Critical self-scan evidence at its exact SHA.

The trusted supervisor holds the oracle specification and evaluates functional
responses. Every input starts a fresh candidate subprocess with stdin and
stderr disconnected, a bounded stdout pipe, and no inherited descriptors
outside its standard streams. Its entry point contains only invocation and
serialization logic. The supervisor rejects malformed responses and candidate
verdict fields. Framework reports written in the candidate environment remain
diagnostic data.

Since FIX-22 the protocol is framed. The supervisor:
- accepts exactly one result frame and ignores other output, so candidate logging no longer corrupts it;
- ignores the process exit status after a complete result;
- applies a per-case timeout and an aggregate time budget.

Only `python-unittest` is admitted (`ACCREDITED_TOOLCHAINS`). The oracle and
the unittest runner share their process with candidate code (trust model T1
in `FIX22_EXECUTORS.md`). For the Python oracle, the supervisor checks every
reported exception lineage against the real built-in classes, so a forged
frame obtains nothing that legitimate code could not. The unittest
regression is verified by a harness that never runs candidate code: every
call to a Developer-changed function runs in a separate child process, and
the result frame must carry a stdin-only nonce. On Linux the harness also
requires Yama ptrace_scope >= 1, and it serves work-tree imports and reads
from a snapshot taken before any child runs.

## Why the custom Linux sandbox remains

A GitHub-hosted runner is an ephemeral VM per job. It is not a boundary inside
a job. Code that runs as the runner user in a job:

- can use passwordless `sudo`;
- can read the job's environment, including secrets passed to its steps;
- can read the runner's home and temporary files (`GITHUB_ENV`, `GITHUB_OUTPUT`, a persisted checkout token);
- can reach the network to exfiltrate source or evidence;
- can write any file that a later step reads as evidence.

A separate job without secrets and with `permissions: {}` removes the
credential exposure. It still allows network egress, and it returns results
through artifacts that the candidate controls.

The sandbox closes these paths for candidate code:

- an unprivileged user with an empty capability set and `no_new_privs`;
- new PID, mount, IPC, UTS and network namespaces;
- tmpfs over the runner home, `/tmp` and the runner temp directory;
- read-only trusted inputs;
- a cleared environment;
- resource limits;
- verdicts computed outside the sandbox.

`tests/test_isolation.py` exercises these controls adversarially on hosted
Linux. No simpler alternative has shown equivalent guarantees, so the sandbox
is kept. Replacing it requires an alternative that passes the same
adversarial suite.

## Publication and merge

Local tests simulate the Git Data API and exercise reconstruction and
verification of the evaluated blobs, tree and commits. `publisher.py` checks
both refs before writing, verifies the remote result and exposes only branch
creation or a non-forced update. Hosted pilot receipts bind each evaluated SHA
to its published PR, and the App probe verified a Sandbox-only installation
token. Offline tests cover publication-intent/revocation serialization and
mid-stage delegation withdrawal. A real delegated task and revocation during
a live hosted inference/publication remain NOT_EXERCISED. Cancellation blocks
new authorized work and final ledger writes; it cannot recall an inference or
external ref write that a provider or GitHub already accepted. Pending
publication intent is reconciled against the remote ref before cancellation
finishes. Publishing and merging remain separate; merge is manual.

Before activation, inventory both repositories: collaborators, deploy keys,
default workflow permissions, the Actions approval setting,
`allow_auto_merge`, allowed actions, secret names and installed Apps with
their repository selections. Do not read secret values.
