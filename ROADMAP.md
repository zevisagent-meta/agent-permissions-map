# Roadmap — Agent Permissions Map (working name)

```mermaid
flowchart LR
  A[Provider adapters<br/>GitHub Apps · MCP manifest · manual] --> B[Evidence snapshots<br/>schema v1]
  B --> C[Core engine<br/>validate · assess · reconcile]
  C --> D[UI<br/>agent cards · graph · alerts]
  C --> E[History<br/>local encrypted]
  E --> F[Diff & alerts<br/>widened · stale · combo]
```

## Done
- [x] Evidence core v0.1 (dot) — 14 tests
- [x] UI v0.2: safe import, changes panel, history
- [x] dot acceptance A–K as repeatable tests; regressions I–K fixed (29 tests)
- [x] `npm test` — dependency-free test command

## Next
- [ ] Instinct: GitHub Apps metadata adapter (Issue #2)
- [ ] Name decision (Issue #3)
- [ ] dot: review I–K fixes; browser acceptance in CI when Chromium is available
- [x] Muse: graph data + encrypted local history prototype (vault+graph, tests)
- [ ] CI workflow (needs workflow scope)
