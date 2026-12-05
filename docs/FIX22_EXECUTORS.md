# FIX-22: executor protocol, lifecycle and admission

Diagnosis: a deterministic audit of every executor (2026-12-03), prompted by
two independent review findings on JavaScript and Java oracle stdout.

FIX-22 fixes the root causes in every executor. It does not enable any new
language: only `python-unittest` is admitted (S6).

## Root causes and solutions

| Root cause | Solution | Defects |
|---|---|---|
| RC-A: the oracle protocol shared stdout with candidate output | S1: protocol v2 frames | D1, D18 |
| RC-B: the supervisor waited for EOF and exit status 0, with no aggregate time budget | S2: explicit exit, early result, budgets | D8, D9, D16 |
| RC-C: values without a portable form were classified as infrastructure errors | S3: `nonportable` outcome, input validation | D6, D10, D15 |
| RC-D: Java methods were resolved by exact parameter types | S4: deterministic overload resolution | D7 |
| RC-E: the reporting worker shares the process with candidate code | S5: exception identity, Core unittest runner, trust model T1 | D4, D5, D12 |
| RC-F: language admission depended on registry data only | S6: `ACCREDITED_TOOLCHAINS` | D17 |
| RC-G: portability, PHP decoding and TypeScript capability | S7: PHP path and decoding; TypeScript limit documented | D11, D13, D14 |

### S1: protocol v2

Every worker writes protocol frames as single lines that begin with
`\x1eFACTORY-ORACLE/2 `. Each frame is preceded by a newline, so it always
starts at the beginning of a line:

- `invoking`: written just before the target is called, after import and resolution.
- `result <json>`: the outcome.

The supervisor (`_read_frames` and `_candidate_response` in `factory_exec/oracle.py`) reads the stream incrementally:

- It discards every line that is not a frame, up to 4 MiB in total.
- It requires exactly one result frame of at most 1 MiB. A second frame, or an unknown frame, is an error.
- It tolerates a trailing CR from text-mode writers on Windows.

Before candidate code loads, each worker redirects language-level stdout:

- Python: `dup2` of fd 1, as before.
- JavaScript and TypeScript: `process.stdout.write` goes to stderr.
- PHP: output buffering, a private `php://stdout` handle, and `display_errors=stderr`.
- Java: `System.setOut(System.err)`, with the protocol on the original fd 1 in UTF-8.

Raw writes to fd 1 can still occur, for example PHP `fwrite(STDOUT)` or Node
`writeSync(1)`. They are discarded as non-frame lines.

### S2: lifecycle and budgets

After writing its result frame, each worker exits explicitly:

- Python: `os._exit(0)`.
- JavaScript and TypeScript: the `process.exit` captured at startup.
- PHP: `exit(0)`.
- Java: `Runtime.halt(0)`.

The supervisor accepts the result as soon as the frame arrives. It waits at
most 2 s for EOF, then stops the process. It ignores the exit status.

Timeouts:

- A timeout after `invoking` is `{"outcome": "timeout"}`. The judge records it as `fail`, detail `timed out after invocation`.
- `classify` returns ERROR, never RED, for such a case in the red phase, because the host may cause a timeout.
- Without `invoking`, a timeout or crash remains an infrastructure error.

Budgets:

- `run_oracle` and `run_polyglot_oracle` take `budget`: 480 s by default.
- `measure_coverage` takes `budget`: 300 s by default.
- Each case runs for `min(call_timeout, remaining)`.
- A case stopped by the budget, or not started because the budget is spent, is `error` with detail `acceptance time budget exhausted`.
- Coverage raises `NOT_READY`.
- Together, these bounds stay below the 20-minute stage job limit, so a clean NOT_READY occurs before a job cancellation.

### S3: representability

A return value without an exact portable JSON form becomes
`{"outcome": "nonportable", "kind": ...}`, and the judge records it as `fail`.
Examples:

- Python: a `set` or NaN.
- JavaScript: `undefined`, a float, a BigInt, a non-plain object, or a thrown non-Error.
- PHP: a float, or a string that is not valid UTF-8.
- Java: `double`, `char`, or a `void` method.

The Python worker catches `BaseException` from the target. `SystemExit` is
therefore the target's behaviour (`raises`), not an infrastructure error.

`validate_tests` now refuses these inputs for non-Python oracles:

- lone surrogates, in values and object keys;
- nesting deeper than 32;
- for PHP, empty objects and objects with integer-like keys, which PHP would return as lists.

### S4: Java overload resolution

The driver considers public, static, non-synthetic, non-varargs methods with
the requested name and arity.

Applicable parameter types for each JSON scalar:

- integer: `int`, `Integer`, `long`, `Long`;
- integer outside the `int` range: `long`, `Long`;
- boolean: `boolean`, `Boolean`;
- string: `String`;
- null: any reference type.

Selection:

- The driver chooses the single method that is at least as specific as every other for each argument.
- Two equally specific methods give the error `ambiguous overload`.
- If no method applies, the result is `missing function`, as before. `new_function` intent for Java remains refused by `validate_target`.

The class is initialized before `invoking`. A failing static initializer is a
load failure.

### S5: exception identity and the unittest regression

Exception identity:

- Python and JavaScript capture the built-in exception classes before any candidate code runs.
- Java treats classes from the bootstrap or platform loader as trusted. It checks candidate class names against common `java.*` packages.
- A candidate class that reuses a trusted name is reported as `~Name` or `~qualified.Name`, which never matches an expected identifier.
- Custom exception names defined by the specification still match.
- PHP already reports fully qualified names, and built-in classes cannot be redeclared.

The `python-unittest` regression:

- It runs `factory_exec/unittest_worker.py`, which discovers `tests/` exactly as the former inline launcher did and writes one result frame with the counts.
- The verdict (`unittest_status`) never comes from candidate stderr.
- The run count must be at least `declared_unittest_methods`. That function counts the `test*` methods of `TestCase` classes, statically, in test files that the Developer cannot change.
- Errors, unexpected successes or skips give ERROR. Failures give FAIL.

### S6: admission

`factory_pipeline.registry.ACCREDITED_TOOLCHAINS = {"python-unittest"}`.
`registered_task()` refuses every other toolchain with
`NOT_READY: registered toolchain is not accredited`, even when the registry,
project contract and specification are consistent. This function is the only
admission point: intake, architect, recovery and the cloud controller all call
it. Accrediting another toolchain requires a reviewed Core change and hosted
evidence.

### S7: portability and capability limits

- PHP maps `/` in module paths to `DIRECTORY_SEPARATOR` before `realpath` (D11).
- PHP decodes JSON objects as arrays, so `array` parameters accept them (D14).
- TypeScript supports only erasable syntax (D13). `enum`, `namespace`, parameter properties and other transforms fail at import and give ERROR. This is a documented capability limit, not a fix.

## Trust model T1

The oracle worker and the unittest runner report from a process that also runs
candidate code. That code can write its own protocol frame and exit. The
supervisor therefore treats every frame as candidate-controlled data and
bounds what a forged frame can obtain.

### Acceptance oracle (Python): closed by capability equivalence

A candidate can always return any value or raise any exception it likes; that
is the behaviour under test. A forged frame must not obtain more than that.

- `return` frames carry a value the candidate could return directly. The
  supervisor alone holds the expected values and compares them.
- `raises` frames are checked in the supervisor by `python_lineage_error`
  against the real built-in exception classes of the trusted interpreter:
  - the reported built-in names must be exactly the MRO of one real built-in class;
  - a lineage that cannot exist (bare, reordered or duplicated names) is an infrastructure error;
  - a lineage that joins unrelated built-in families is `fail` (`ambiguous exception lineage`), whether it is forged or a real class such as `class E(ValueError, TypeError)`. One exception can then no longer satisfy unrelated `raises` expectations.
- `timeout`, crash and missing outcomes can only harm the candidate. Red never accepts a timeout as RED.

Before this check, a forged frame claiming `TypeError`, `ValueError` and
`KeyError` at once passed every `raises` expectation. Now it fails
(`tests/test_t1_integrity.py`).

What remains is input-specific behaviour (special-casing test inputs). That is
a property of the implementation, not of the evidence channel. Review and
audit handle it.

### Unittest regression: verifier separated from candidate code

When GREEN runs the regression, `PilotExecutor.regression` receives the
Developer's changed paths and runs `factory_exec/isolated_unittest_worker.py`.

**Separation.** The harness process runs unittest, the base code and the
Tester's tests. It never executes a Developer-changed source file.

Isolation is decided by **resolved source file**, not by module name. One
finder replaces the standard `PathFinder`. Whatever name or search-path entry
a test uses, a module whose source is a changed file becomes a proxy, while
unchanged parent packages still run their real `__init__.py`. Each call to a
proxied function runs in a fresh child process through the oracle worker.
Only data comes back:

- a return value;
- an exception lineage, validated against the real built-in classes and
  re-raised in the harness as the real built-in type.

**Controls inside the harness:**

- **Nonce.** The supervisor sends a random nonce on stdin, never in argv or
  the environment. The result frame counts only if it carries that nonce.
  The child runs as the same user. The harness therefore refuses to run on
  Linux unless Yama `ptrace_scope >= 1`, which blocks attaching to, and so
  reading the memory of, a non-descendant. Without the nonce, a frame that a
  child writes through `/proc/<harness>/fd` before killing the harness is
  inconclusive.
- **Snapshot.** Every work-tree file is snapshotted before the first child
  runs. Work-tree imports are resolved only against the snapshot, never the
  live disk. Reads of snapshotted files are served from it. A child therefore
  cannot rewrite a test helper or fixture, and cannot add a source file, a
  `.pyc` or an extension module that the verifier would load.
- **Source reads.** `open`, `io.open` and `io.open_code` refuse to read a
  candidate source, or a Python source created during the run. This blocks
  `spec_from_file_location`, `SourceFileLoader`, `runpy.run_path` and
  `exec(open(...))` inside the verifier.
- **No shadowing.** The work tree is appended after the standard library on
  `sys.path`. A changed file that shadows a standard-library module is
  proxied, never executed.
- **Unsupported use is never PASS.** Using a proxied attribute other than as
  a call (truth value, constant, class) raises an isolation error. A
  multi-family exception fails.

**Results.**

- Before: an in-process runner reported PASS for a candidate that patched
  `unittest`, or that forged the runner frame and exited.
- Now: FAIL or ERROR (`tests/test_t1_isolated_regression.py`).
- The static count (D12) still applies.
- `factory_exec/tamper.py` remains as defence in depth.

**Interface limit.** Only candidate functions called with JSON-portable values
are supported. A tuple returns as a list. Suites that need candidate classes
or objects are inconclusive (ERROR) and stop for human review. They never
pass by default.

**Assumptions.**

- The kernel enforces Yama ptrace restrictions and `/proc` permissions.
- Tests and base code come from the base and the Tester. The Developer
  cannot change them.

The experimental PHP and Java oracles have no lineage check. They are not
admitted (`ACCREDITED_TOOLCHAINS`).

### TypeScript/Vitest: accreditation pilot (v1.1.0)

`typescript-vitest` is **not accredited** for the STRICT profile (FAST and
STANDARD run it conventionally; see `docs/OPERATIONS.md`). A STRICT
accreditation pilot is **disabled**: `registry.PILOT_ADMISSIONS` is empty until
the owner authorizes one and a reviewed Core change names it, bound to one
project, repository and specification. When enabled, the pilot is admitted
only when all of these hold (enforced in `registered_task`):

- the registry entry sets `"accreditation_pilot": true`;
- the project ID, its repository and the specification ID equal the
  `PILOT_ADMISSIONS` entry (the planned pilot is `SBX-0003`);
- the binding declares `regression_include`;
- there are no application packages (`native_packages` or `dependencies`).

Every other STRICT use of the toolchain is refused with
`NOT_READY: registered toolchain is not accredited`. The execution contract of
the task is marked `"accreditation_pilot": true`. Admitting the toolchain for
general use needs a later reviewed Core change with the pilot's hosted
evidence.

**Exception lineage (JS and TS acceptance).**
- `js_lineage_error` checks every `raises` frame against the real built-in
  error chain: `[Error, Object]` or `[X, Error, Object]`.
- Two built-in families at once fail as `ambiguous exception lineage`.
- Any other malformed chain is an infrastructure error.
- Before this check, a forged frame satisfied `TypeError` and `RangeError`
  expectations at once.

**Isolated regression.** The verifier is `factory_exec/typescript_regression.py`
plus `isolated_vitest_harness.mjs`.
- **Read-only tree.** The regression tree (base, Tester tests, candidate) and
  the Core-pinned Vitest 5.1.2 are installed in the sandbox's trusted area:
  root-owned, never writable by the sandbox user, mounted read-only
  (`Sandbox.load_trusted_tree`). A child process cannot rewrite tests, base
  code or the framework.
- **Core configuration.** The Core harness starts Vitest with
  `config: false`, so no `vitest.config.*` or `vite.config.*` of the project is
  read. Only the test files matched by `regression_include` run, in one forked
  worker with socketpair IPC, which a child cannot reopen through `/proc`,
  with `allowOnly: false`.
- **Proxied candidate modules.** Every import that resolves to a
  Developer-changed source file becomes a proxy. The decision is made by
  resolved file, so an unchanged base module that imports the candidate also
  gets the proxy. Each call runs the Core oracle worker in a fresh child
  process. Only a portable value, or a built-in error rebuilt from a validated
  lineage and its message, returns to the harness.
- **Guard.** A Core setup file refuses direct loads (Node loader hooks) and
  file reads of changed sources inside the test worker.
- **Verdict.** It comes only from the single harness frame carrying a nonce
  sent on stdin. The executed test count must reach a static count of the
  declared `it`/`test` calls. Skips, `.only`, collection errors, a non-function
  export or a missing frame give ERROR, never PASS.

**Strict type check.**
- The Core-pinned TypeScript 6.0.3 compiles the changed sources with a Core
  configuration: `strict`, `erasableSyntaxOnly` and `verbatimModuleSyntax`, no
  DOM or Node ambient types.
- It never executes candidate code. Its errors make the regression FAIL.

**Pinned Node.**
- The TypeScript oracle, the type check and the harness run only Node
  `v24.23.0`.
- The supervisor installs it from the official archive, with the archive
  SHA-256 and the binary SHA-256 both pinned
  (`factory_exec/node_toolchain.py`), root-owned under `/opt/factory-node`.
- Each use re-verifies the binary and its version. There is no fallback to the
  host Node.

**Interface limits (inconclusive or FAIL, never a false PASS).**
- Changed modules may export only named functions.
- Arguments and results must be JSON-portable.
- Asynchronous candidates resolve before returning.
- Thrown errors arrive as their built-in class with the message.
- Custom error classes are not reconstructed.
- The task may not write test framework configuration files.

## Defect, solution, file and test map

All tests are in `tests/test_fix22_executors.py`, except those marked otherwise.

| Defect | RC | Solution | Files | Tests |
|---|---|---|---|---|
| D1: candidate stdout shared the protocol channel | A | S1 | all `oracle_worker.*`, `FactoryOracleWorker.java`, `oracle_java_launcher.py`, `oracle.py` | PY-02, JS-02..05, JS-04b, TS-02, PHP-02..05, JV-02, JV-03 |
| D4: forged protocol frame, then exit | E | S1, S2, T1 | workers, `oracle.py` | PY-09, JS-12, PHP-09, JV-08, `test_D4_second_protocol_frame_is_rejected` |
| D5: exception identity by simple name | E | S5 | `oracle_worker.py`, `oracle_worker.mjs`, `FactoryOracleWorker.java` | PY-08, PY-08b, PY-08c, JS-11, JS-11b, JV-07, JV-07b |
| D6: non-portable values classified as infrastructure | C | S3 | workers, `oracle.py` (`judge`) | PY-03..05, JS-06..08, JS-13, JS-14, PHP-06, PHP-10, JV-06; `test_isolation` "invalid numeric output" |
| D7: Java exact-type method lookup | D | S4 | `FactoryOracleWorker.java` | JV-04, JV-05, JV-05b, JV-05c |
| D8: response delayed by lingering work | B | S2 | workers, `oracle.py` | PY-06, JS-09, `test_D8_response_is_not_delayed_by_lingering_work` |
| D9: candidate exit status taints a response | B | S2 | workers, `oracle.py` | PY-10, JS-10 |
| D10: `BaseException` from the target | C | S3 | `oracle_worker.py` | PY-07 |
| D11: PHP path separator | G | S7 | `oracle_worker.php` | PHP-08 |
| D12: regression verdict from candidate stderr | E | S5 | `cloud.py`, `unittest_worker.py` | `UnittestRegressionTests`; `test_registered_factory` skipped and error cases |
| D13: TypeScript non-erasable syntax | G | S7 (documented limit) | none | TS-03 (asserts the deterministic ERROR) |
| D14: PHP objects decoded as `stdClass` | G | S3, S7 | `oracle_worker.php`, `oracle.py` | PHP-07, `test_D15_D14_portable_input_validation` |
| D15: inputs that PHP or Java cannot receive | C | S3 | `oracle.py` | `test_D15_D14_portable_input_validation` |
| D16: no aggregate time budget | B | S2 | `oracle.py`, `line_coverage.py`, `oracle_java_launcher.py` | `test_D16_timeout_and_aggregate_budget` |
| D17: admission depended on data only | F | S6 | `registry.py` | `AdmissionTests`; `test_registered_factory` pytest binding |
| D18: tests required ERROR for stdout | A | S1 | tests | `test_isolation` polyglot "forged stdout", Python worker binding |

## Not changed

- Sandbox isolation, network denial, limits, permissions and privileges.
- Authorization, delegation, revocation, fencing and the evidence ledger.
- The accreditation contract and workflows.
- Production registry data.

Expected values never enter the candidate process.

Java still compiles once per case. The budget bounds the total time; compiling
once per stage is a possible optimisation, not a correctness fix.
