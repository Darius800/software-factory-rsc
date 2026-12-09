# Troubleshooting

- CI fails in Java preparation. Check the normalized preparation error and
  the dependency logs. Maven needs its Surefire provider available offline.
- `NOT_READY` after acceptance. Treat malformed output, timeouts, missing
  results and process failures as execution errors. Compare the request and
  response schema without printing private expected values.
- A provider or GitHub write disconnects. Treat the outcome as unknown. Check
  the durable call receipt or publication intent; do not repeat the POST. GET
  requests have at most three bounded attempts. Resume only with the original
  live authorization or specific recovery authorization.
- Run is over 120 minutes or daily project quota is exhausted. New work fails
  closed. Use the separate `cancel` operation to revoke and release the task;
  budget exhaustion does not authorize another inference.
- A security tool errors or skips. Install the pinned tool with the trusted
  installer. Re-run the required gate against the exact candidate SHA.
- Branch protection or Rulesets return the plan-specific `403`. Record it as
  informational under the owner's GitHub Free decision. Verify the controller's
  writer inventory, separate credentials and durable state independently.
- Hosted quota is unknown. Have the owner verify included minutes and the
  billing limit in GitHub/provider settings before new hosted runs. The
  current GitHub token cannot read Actions billing; do not broaden its scope
  just to query billing. Use Billing settings.

## `*_stage_persistence` or `*_persistence` with `outcome: received`

The provider response is already stored as a `received` receipt; no inference is lost.
A stage commit is one compare-and-swap on the ledger ref. A lost CAS (`cause: ConflictError`,
for example a concurrent ledger write or a stale read of the ref) proves nothing was written,
so the stage is replayed on a fresh snapshot up to five times; each replay re-checks the task
state, revocation, expiry and authority. If it still fails, the diagnostic names only the cause
class and, for a refused GitHub call, `http_status`. Re-run the same wave as the owner: the
receipt is replayed and no new inference is made.

## `tester_oracle_inputs` or `oracle inputs are not bound to the acceptance criteria`

An oracle case has no `args`, or its `args` differ from the `args` declared by its acceptance
criterion. Executing it would call the target with the wrong inputs: cases expecting an
exception pass vacuously and the rest can never pass. Declare literal `args` on every
acceptance criterion of new specifications so the Tester copies them exactly.
