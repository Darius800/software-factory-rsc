# Client integration templates

`factory-runtime.yml` verifies the distributed runtime with no secrets and no
write permissions. Pin the action and `core-sha` to the same reviewed full SHA
and set the reviewed manifest digest. `factory-task.md` is the issue template for a task proposal.

Use `tests/fixtures/governance/pilot/project.json` as the structural reference
for a Project Contract. Change the repository, base branch, approved roles,
adapter, writable paths and human approver before validating the contract.
Keep the fixture's authorization and evidence in tests.

| Client | Root and adapter configuration |
| --- | --- |
| Python service | Inventory Python repository roots and select the actual unittest or pytest layout. |
| Multi-language repository | Inventory separately maintained Python, Node, Java or PHP roots before writing the contract. |
| Application with deployment files | Inventory application and deployment roots. Protect deployment configuration in the contract. |
| Web application | Inventory the application and test runner. Scope each task to one confirmed module. |
| Generic | Use the confirmed adapter for the selected root and the approved security profile. |

Run the verifier in the Sandbox first. Production clients need their own
reviewed contracts, write scope and approvals. The verification workflow is
limited to distribution. Live execution and publication require separate
controller wiring and cloud attestation.
