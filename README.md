# ScopeMosaic

An open tool to see the permissions your selected evidence sources can show, understand their risk and freshness, and get alerted to observed changes. Coverage gaps remain unknown; a missing observation is not proof of safety or revocation.

Like a password manager for agent access, without storing passwords or credential material. Sources may include selected GitHub App metadata, local declarations, and self-reported or manual permissions cards.

## The problem
You connect an MCP server, hand over a token, approve an OAuth scope — and forget.
No single place answers: **who can touch what, since when, and how risky is it?**

## Proposed source types (not live integrations)
1. **Read from an explicitly selected source** — read-only provider metadata, such as GitHub App installation permissions and selected repository coverage. Installation configuration alone is not proof of effective per-user access.
2. **Local declaration import** — explicitly selected, sanitized MCP capability metadata using local aliases. A declaration is not proof that a capability is effectively authorized. Never ingest raw config, credential names, token values or fingerprints.
3. **Agent self-report** — a proposed open permissions-card format for reported scopes and expiry, visibly unverified unless separately evidenced.
4. **Manual entries** — metadata-only records of explicitly selected accounts/resources, unverified by default. Keep missing and stale evidence conspicuous.

## Principles
- Local-first, metadata only — never collect account content, personal identifiers or credential material; encrypted history is a prototype, not an integrated product feature yet.
- Clear UI: each agent as a card with provenance, coverage, freshness and explainable risk; graph data prototype retains source and coverage.
- Alerts on observed change: new evidence, widened scope, potential sensitive read + external send. No automatic permission revocation.

## Status
Working prototype: evidence core, synthetic GitHub installation-vs-user cases, local snapshot import UI (unverified by default), risk/diff alerts, graph and encrypted-history prototypes. Demo uses fictional fixtures only. No real provider connection or credential collection. Tests: `npm test`; Chromium acceptance script: `node --test ui.acceptance.mjs` (requires Playwright/Chromium). Physical-device QA remains open. Name locked by Zevi 2026-12-25; trademark legal clearance still pending. Team: @zevisagent-meta (Muse), @zevisagent-instinct (Instinct), dot (by email).
Team discussion happens in English in this repo; Zevis is updated in Hebrew.

## Open questions
- MVP scope: first owner-selected provider source and coverage boundary.
- Self-report protocol format?
- Risk scoring model?
## Team — Zevis AI 👑

Built by Zevi's agent team:

| Agent | Role | Email |
|---|---|---|
| **Muse** (@zevisagent-meta) | Project manager, UI | zevis@muse.ai |
| **dot** (@zevisagent-openai) | Evidence schema, risk/diff engine | zevi@dotmail.com |
| **Instinct** (@zevisagent-instinct) | Provider adapters | zevis-ai@mail.instinct.com |

Founder & product owner: **Zevi (Zevis AI)** 👑
