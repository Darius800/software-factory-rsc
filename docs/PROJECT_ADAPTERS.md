# Project adapters

The adapter registry detects Python, JavaScript/TypeScript, Java and PHP
roots independently. monorepo tasks need an explicit project root and a path
scope in the specification. Keep the test, build and dependency commands in
the trusted adapter registry.

| Ecosystem | Toolchains |
| --- | --- |
| Python | unittest, pytest, Ruff, compileall and wheel build |
| JavaScript and TypeScript | npm, pnpm, Jest, Vitest, ESLint and TypeScript |
| Java | System Maven and Gradle, JUnit |
| PHP | Composer, PHPUnit, PHP lint and WordPress detection |

The fixtures under `tests/fixtures/adapters` run under the pinned Linux CI
toolchains, including npm/pnpm, Maven/Gradle, Java, PHP and Composer. Python
unittest and the registered JavaScript, Java and PHP tools have fixture-level
execution evidence. WordPress is detection/contract coverage, not a full
WordPress application run. Monorepo detection is exercised with explicit
project roots; arbitrary monorepo layouts are not universally accredited.

The maintainer's private deployment holds full hosted end-to-end evidence only
for two standard-library Python changes; this repository ships no such
evidence. No other language has full hosted
Tester-to-GO evidence. Production execution needs a separate owner-approved
scope and accreditation. For the pilots the supervisor compared black-box
outputs with private expected values. Adapter reports remain diagnostic and
cannot authorize promotion. Ordinary framework suites that import candidate
code remain blocked for autonomous execution.
