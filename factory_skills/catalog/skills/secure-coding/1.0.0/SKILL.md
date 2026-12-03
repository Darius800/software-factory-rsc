---
name: secure-coding
description: Secure coding rules for implementation and code review. Use when writing or reviewing code in Python, TypeScript, Java or PHP.
license: LicenseRef-Factory-Internal
---

# Secure coding

Treat every input as untrusted until validated. Prefer the safe default of the platform.

## All languages

1. Validate input at the boundary: type, length, range, format. Reject; do not repair.
2. Injection: use parameterized queries and safe APIs. Never build SQL, shell commands, paths or templates by string concatenation with input.
3. Never pass input to eval, exec, dynamic import or a shell.
4. Paths: resolve, then check the result stays inside the allowed directory. Reject symlinks where they matter.
5. Deserialization: never deserialize untrusted data into objects. Use plain data formats with a schema.
6. Secrets: never hardcode, log or return them. Read them from the runtime configuration.
7. Authorization: check it on the server for every request and every object.
8. Errors: fail closed. Do not leak stack traces, internal paths or secrets in messages.
9. Cryptography: use the standard library or a vetted library. No custom algorithms. Use a secure random source.
10. Dependencies: add none unless the specification allows it.
11. Logging: log security decisions without sensitive values.

## State, money and replay

12. Idempotency: a retried state-changing request must not apply twice. Use an idempotency key or a unique constraint.
13. Concurrency: no check-then-act on shared state. Use a database constraint, a lock or a conditional update.
14. Atomicity: a multi-step change commits completely or not at all. Use one transaction.
15. Money: integer minor units or a decimal type, never floating point. Every transfer debits and credits in the same transaction.
16. Replay: reject a reused nonce, token or signed message. Check the timestamp window and the signature before acting.

## Output encoding

17. Encode output for its exact context: HTML body, HTML attribute, JavaScript, URL component, CSS, SQL identifier, shell argument, log line. One encoder per context. Prefer the template engine's automatic escaping.

## Python

- No pickle, marshal or yaml.load on untrusted data; use json or yaml.safe_load.
- subprocess with an argument list and shell=False.
- Use secrets, not random, for tokens.

## TypeScript

- No eval or new Function. Avoid innerHTML with input.
- Validate request bodies with a schema. Guard against prototype pollution.
- child_process.execFile with an argument array, never exec with input.

## Java

- PreparedStatement for SQL. No ObjectInputStream on untrusted data.
- Disable external entities in XML parsers.

## PHP

- PDO prepared statements. No unserialize on untrusted data.
- Encode HTML output with htmlspecialchars and ENT_QUOTES. No include or require with input.

## Review mode

Report each finding with file, line, rule number, impact and a concrete fix. Mark uncertain findings as uncertain. Do not omit a finding to keep the report short.
