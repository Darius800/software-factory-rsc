---
name: tdd
description: Test-first workflow bound to acceptance criteria. Use when writing tests before code (tester) and when implementing against those tests (developer).
license: LicenseRef-Factory-Internal
---

# Test-first

Tests come from acceptance criteria. Code comes from failing tests.

## Independence

The tester works from the specification only. The tester does not design or write the implementation. The developer does not write, edit or weaken the tests. Neither one approves the other's work.

## Tester, tests phase

1. Write at least one test per acceptance criterion. Label each test with its criterion, for example `AC: AC-1`.
2. Use the level from the test plan: unit, integration or end-to-end.
3. Each test asserts the observable result in the then clause. One behaviour per test.
4. Cover the boundary on both sides when a criterion has a limit.
5. Expected RED: on the base commit each new test runs and fails an assertion about the missing behaviour.
6. Infrastructure error is not RED: an import error, syntax error, missing dependency, broken fixture, timeout or environment failure. Report it as an error and fix the test setup. Never count it as a failing test.
7. Do not write or change production code.
8. Write only inside the authorized write scope.

## Developer, implementation phase

1. Do not edit, delete, skip or weaken the tests from the tests phase.
2. Write the smallest change that makes the failing tests pass.
3. Keep all existing tests green. Do not change unrelated behaviour.
4. Do not add features outside the specification.
5. Write only inside the authorized write scope.
6. If a test looks wrong, stop and report it. Do not work around it.

## Report

List each acceptance criterion with its test name and the result you observed. Do not claim a result you did not observe. The executor runs the tests and records the evidence; your report is not evidence.
