# PB-JOB-001 — SQLite Migration Collision Coordination

**Priority:** P0 — release-blocking. **Status:** READY. **Related:** PR #13 (A2), PR #18 (A1).

## Problem
A1 and A2 independently add different evidence tables using SQLite migration version 24, each gated by currentVersion < 24. Integrating one branch first can skip the other's migration and leave a required table absent.

## Required work
1. Inspect main, PR #13, PR #18, migration initializer and current migration tests. Confirm exact heads before editing.
2. Coordinate with both branch owners. This job exclusively owns migration numbering and initializer changes while active.
3. Design a monotonic, idempotent upgrade path for fresh DBs, populated v23 DBs, and v24 DBs containing only one of the two evidence tables.
4. Prove both feature integration orders. Do not merely change one version to 25 without handling existing v24 databases.
5. Ensure both tables, indexes and append-only triggers exist after initialization, even when legacy schema_migrations records version 24.
6. Preserve transactions, startup concurrency safety, evidence and append-only controls.
7. Add migration tests for both merge orders, fresh DB, v23, each partial v24 state and repeated initialization.
8. Complete the focused module, then run relevant tests together, fix, rerun and verify CI on exact final SHA.

## Acceptance
- Both evidence schemas always exist for all supported upgrade states.
- Both integration orders pass tests.
- Existing v24 DBs upgrade without data loss.
- Migration history remains monotonic and accurate.
- No unrelated feature changes; no merge.

## Forbidden
No DB deletion/recreation, no falsifying migration history, no weakening signer/applicability checks, and no manual version bump without schema proof.

## Deliver
Focused PR, final SHA, matching CI run, compatibility matrix and explanation of both merge orders. State residual blockers.

## Progress
- Claim: unclaimed
- Agent:
- Started UTC:
- Branch:
- Current SHA:
- Notes:
