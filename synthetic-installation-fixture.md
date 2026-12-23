# Synthetic installation fixture adapter

This is the offline part of the first adapter. It accepts one deliberately small, hand-authored installation-shaped JSON format and emits an evidence snapshot v1 for review. It is not a GitHub API response parser or a live integration. The fixture aliases do not identify real accounts, repositories, or installations.

```mermaid
flowchart LR
    A[Hand-authored fictional declarations] --> B[Validate shape, demo aliases and UTC time]
    B --> C[Map declared capabilities to snapshot v1]
    C --> D[Evidence importer and UI candidate]
    C --> E[Status remains unknown]
```

A supplied declaration maps to `self_report` evidence in a `partial` snapshot, even when all three fictional fields are present. A simulated failed attempt maps to an `error` snapshot with no observations. Neither means access was granted, revoked, or exhaustively checked. The local coverage alias is explicit and separate from declared scope; changing a scope does not change the observation's identity. No network or dependencies are used.

Run `node synthetic-installation-fixture.test.mjs` with a current Node.js version. The example, mapper and tests work without running any other project code. The output targets the checked-in v1 snapshot contract; live access, provider authentication, automated discovery and reconciliation are outside this contribution.
