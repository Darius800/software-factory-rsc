# Third-party notices

Software Factory RSC is licensed under the Apache License, Version 2.0
(`LICENSE`). This file lists third-party material. Each entry states whether
the material is **included** in this repository or only **downloaded at run
time**. Downloaded material is fetched by exact version and SHA-256 and is not
redistributed by this repository.

## Included in this repository

| Component | Location | Licence | Notes |
|---|---|---|---|
| Caveman skill (Julius Brussee), revision `e74a11ccdb38b98d15c9f9545787c907dd15f0ab` | `factory_skills/catalog/skills/caveman/1.0.0/SKILL.md` | Apache-2.0 | Modified derivative. Licence and notice: `factory_skills/catalog/third_party/caveman/LICENSE` and `NOTICE`, which also state the changes. Not the official Caveman skill. |

The other seven catalog skills (`asdd`, `find-skills`, `grill-me`,
`secure-coding`, `security-audit`, `tdd`, `threat-modeling`) are original work
licensed under Apache-2.0. `grill-me` and `find-skills` share only their names
with `mattpocock/skills` and `vercel-labs/skills` (both MIT). Those upstream
files were evaluated and no text was reused (see
`docs/SKILLS_ENGINE_IMPLEMENTATION.md`).

Lockfiles (`factory_exec/node_runtime/*/package-lock.json`) and the pinned
requirement list (`factory_exec/pytest_runtime/requirements.txt`) name
third-party packages. They contain metadata only, not package code.

## Downloaded at run time (not redistributed)

| Component | Version | Licence | Used by |
|---|---|---|---|
| Gitleaks | 8.30.1 | MIT | `factory_security.tools` |
| actionlint | 1.7.12 | MIT | `factory_security.tools` |
| OSV-Scanner | 2.7.1 | Apache-2.0 | `factory_security.tools` |
| ShellCheck | 0.11.0 | GPL-3.0 | `factory_security.tools` (executed as a separate program) |
| zizmor | 1.33.1 | MIT | `factory_security.tools` |
| Semgrep Community Edition | 1.187.0 | LGPL-2.1 | `factory_security.tools` |
| JUnit Platform Console Standalone | 1.13.4 | EPL-2.0 | `factory_exec.framework_binaries` |
| PHPUnit | 11.5.57 | BSD-3-Clause | `factory_exec.framework_binaries` |
| pytest and its wheels (`iniconfig`, `packaging`, `pluggy`, `pygments`) | see `requirements.txt` | MIT, Apache-2.0/BSD-2-Clause, MIT, BSD-2-Clause | `factory_exec.dependencies` |
| Jest | 30.5.2 | MIT | `factory_exec.node_runtime` |
| Vitest | 5.1.2 | MIT | `factory_exec.node_runtime` |
| Claude Code CLI (`@anthropic-ai/claude-code`) | 2.1.332 | Anthropic commercial terms (not open source) | Developer stage (`.github/claude-accreditation`, installed with `npm ci` in the caller's job) |

The transitive npm packages are listed in the corresponding lockfiles,
together with their licence metadata as published on the npm registry.
