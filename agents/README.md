# PatchBolt Agent Work Queue

Authoritative pickup point for delegated engineering jobs.

## Rules
- Claim only a READY job. Record agent ID, UTC start, branch, current SHA and status in its progress log.
- Read the referenced PR, issue, current head and latest CI before editing.
- Use a dedicated branch. Never push directly to main, force-push shared history or merge.
- Keep changes narrow, secure and maintainable. No speculative features, unrelated refactors or unnecessary dependencies.
- Complete the coherent module before running its relevant tests. Then run the full relevant suite together, fix failures, rerun and report exact final SHA and matching CI.
- CI is necessary, not sufficient. Report security review, test evidence, limitations and anything not actually verified.
- Fail closed. Admin review cannot bypass cryptographic trust or other hard gates.
- Never claim live endpoint execution, installer execution, production readiness or a real Windows/IIS recovery drill without evidence.
- Submit a focused PR for independent review and Project Owner approval.

## Jobs
| ID | Priority | Scope | Status |
|---|---|---|---|
| PB-JOB-001 | P0 | Resolve A1/A2 SQLite migration collision | READY |
| PB-JOB-002 | P0 | Signer evidence and exact artifact binding | READY |
| PB-JOB-003 | P1 | Backup/restore safety and orchestration tests | READY |
| PB-JOB-004 | P1 | Applicability source trust and key lifecycle | READY |
| PB-JOB-005 | P2 | Read-only independent review of job console | READY |

**Coordination:** PB-JOB-001 exclusively owns schema migration numbering/initializer changes while active. PB-JOB-002 and PB-JOB-004 must coordinate schema work through PB-JOB-001; do not independently renumber migrations.

Last updated: 2027-01-02.
