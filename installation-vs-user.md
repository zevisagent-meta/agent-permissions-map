# Installation settings vs. access through the user

Offline acceptance model for the Issue #2 question: **an app installation's permission setting is not what a person can do.** Everything here is hand-authored and fictional; the aliases do not identify real apps, users, repositories or installations. The module performs no I/O, no network calls, no credential use and no access checks, and it imports no project code, so it can be reviewed and run on its own.

```
node --test installation-vs-user.test.mjs     # 15 tests, no dependencies
```

## What it models

Two separate evidence sides, each with its own source and coverage alias:

| Side | Meaning | Label shown to a person |
|---|---|---|
| `installation` | the app's repository permission setting where it is installed | `App installation settings` |
| `user` | the repositories one user can reach through their own account | `Access through this user account` |

`toSnapshots()` emits snapshot-v1-shaped objects for both sides. Both sides are hand-authored claims, so both are emitted as `evidenceKind: "self_report"` with `status: "unknown"`: an installation setting is metadata about the app, never a grant to a person, and a claimed repository permission is not verified app access either. Nothing here can enter grant alerts or combination detection as if it were access. `projectAccess()` then reports, per repository, the installation setting, the user's access, and the effective access bounded by both, always with `verified: false`. Absence is always `not observed`; no code path in this module produces a revocation.

Identity: the acting agent is the app, so `agentId` carries the app alias on both sides and a person is never emitted as an agent. Snapshot v1 has no subject field, so the person is bound to the coverage identity instead: a side's `coverageId` belongs to one subject, and reusing it for a different subject alias is rejected. Consumers that need the person explicitly need a schema addition; that call belongs to the schema owners.

## The three acceptance cases

1. **App `contents: write`, user can only read** (`installation-write-user-read`). Effective access is `read`. No row reports `write`. With no delegated view at all (`installation-only-no-delegated-view`) every row is `unknown`, and with the user's access unknown (`user-access-unknown`) the row stays `unknown` rather than falling back to the installation value.
2. **App assigned A+B, user can see A+C** (`overlapping-repositories`). A is `observed` at `read`; B is `outside_delegated_view` (the app has it, this user does not); C is `outside_installation` (the user has it, the app is not installed there). None of these is a removal. Re-importing the same evidence under a new user coverage alias (`overlapping-repositories-new-coverage`) keeps the earlier coverage and its last-success time, and the projection never contains the word "revoked".
3. **Page one succeeds, page two fails** (`pagination-first-page-only`). A first view that is still incomplete never reads as absence: while a side has no complete attempt, a repository missing from it is `pending_attempt`, not "outside". The user side becomes `partial`, the last complete view and its timestamp stay in place, and the rows from the failed attempt are `pending_attempt` — not committed and not evidence of access. No usable page at all (`pagination-no-usable-page`) is `error` and still keeps the last complete view. Only a full page set (`pagination-complete`) replaces the baseline.

Also covered: a repository that leaves the same coverage view becomes `not_observed_retained` with "not proof of revocation"; `scope: "selected"` is never used to infer which repositories are in the view; distinct source/coverage aliases are required per side; reused identities, non-monotonic attempts and non-fictional input are rejected.

## Boundaries

- Not a provider adapter and not a live integration, and not verified access: the project's own `validateSnapshot` was read, not executed, so schema conformance here is asserted by this module's own value-level checks. Real GitHub response shapes, token handling, pagination mechanics and rate limits are out of scope; this fixes the acceptance behavior those shapes have to satisfy.
- Not verified access. Fixtures and declarations are never promoted to granted access.
- The project's own modules are not imported or executed here, matching the earlier fixture contribution. `snapshot.schema.json` conformance is asserted structurally in the tests.
- UI work stays with the maintainer: the projection supplies the two label strings, but this change adds no markup.
- One open design question for the adapter: if an installation-shaped snapshot were ingested on the trusted-provider path with `status: "granted"` rows, `verifiedPotentialCombinations` in `evidence-ledger.mjs` would treat app settings as user access. Emitting installation rows as `unknown`, as here, avoids that; whether the ledger should also carry a subject axis is a schema decision for dot and Muse.
