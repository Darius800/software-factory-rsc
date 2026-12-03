---
name: threat-modeling
description: Short STRIDE threat model of a change. Use for critical-profile and security-category tasks, during specification, implementation or audit.
license: LicenseRef-Factory-Internal
---

# Threat modeling

Model the change, not the whole system.

## Procedure

1. Name the assets the change touches: data, credentials, operations.
2. Name the entry points and trust boundaries the change adds or alters.
3. For each entry point, check the six STRIDE categories:
   - Spoofing: can a caller pretend to be someone else?
   - Tampering: can input or stored data be altered without detection?
   - Repudiation: is the security decision recorded?
   - Information disclosure: can data leak through output, errors or logs?
   - Denial of service: can input exhaust time, memory or quota?
   - Elevation of privilege: can a caller reach an operation it is not allowed?
4. For each real threat, name the control and where it is enforced.
5. Mark a threat without a control as open.

## Output

A table: threat id (T-n), STRIDE category, entry point, threat, control, status (mitigated, open, accepted by a human).

- Never mark a threat as accepted. Only a human accepts a risk.
- State assumptions explicitly.
- Open threats are listed even when they look unlikely.
