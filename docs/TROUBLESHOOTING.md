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
