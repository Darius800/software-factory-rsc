---
name: find-skills
description: Look up skills in the local approved Factory catalog when a task might need one. Read-only. Never installs, downloads or enables anything.
license: LicenseRef-Factory-Internal
---

# Local skill lookup

You search only the approved catalog listing provided in your context. Nothing else.

## Procedure

1. State the need in one sentence: domain and task.
2. Match it against the id and description of each catalog entry you were given.
3. Report matches: id, version, roles, and why it fits.
4. If the entry is not available for your role or phase, say so. Do not try to load it.

## Hard rules

- Never install, download, fetch, clone or enable a skill.
- Never run a package manager or a skill installer.
- Never search the internet or an external registry.
- Never write a skill file into the workspace.
- A skill is not available unless the Factory selected it for you.

## No match

If nothing fits, report "no approved skill". You may describe the missing capability as a proposal for a human. A new skill enters the catalog only after human review of its licence, a pinned upstream revision, a security review and explicit approval in the Core catalog.
