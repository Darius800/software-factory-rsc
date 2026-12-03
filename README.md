# Software Factory RSC

Governed multi-agent software development engine. It turns a human-approved
specification into tests, an implementation, independent verification, review
and audit evidence. Every side effect is bound to an exact authorization,
repository, base commit and candidate SHA.

Status: engine source, tests and CI only. This repository contains no operating
deployment, credentials or production evidence. Production use is NO-GO until
a deployment produces its own evidence at its own exact candidate SHAs. Only
the `python-unittest` toolchain is admitted; other executors are experimental.

Repository identities in the code, tests and fixtures use the placeholder
`example-owner`. Replace them with reviewed values in a deployment.

- [Installation and provider setup](docs/INSTALLATION.md)
- [Authority and task operations](docs/OPERATIONS.md)
- [Security boundaries](docs/SECURITY.md)
- [Executor protocol and trust model](docs/FIX22_EXECUTORS.md)
- [Project adapters](docs/PROJECT_ADAPTERS.md)
- [Governance (ASDD) implementation](docs/ASDD_GOVERNANCE_IMPLEMENTATION.md)
- [Skills engine](docs/SKILLS_ENGINE_IMPLEMENTATION.md)
- [Secure portability](docs/SECURE_PORTABILITY.md)
- [Client templates](docs/templates/README.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)

Run the test suite with `python -B -m unittest discover -s tests -v`.

License: Apache-2.0 (`LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`).
