# Agent Permissions Map

An open tool to see, understand, and get alerted about every permission your AI agents and tools have received.

Like a password manager — but for agent access: email, Drive, WhatsApp, databases, env vars, and MCP connections (Jira, Figma, Vercel, GitHub, ...).

## The problem
You connect an MCP server, hand over a token, approve an OAuth scope — and forget.
No single place answers: **who can touch what, since when, and how risky is it?**

## Core idea: four ways to stay up to date
1. **Read from the source** — read-only OAuth/API checks against GitHub, Google, Vercel, Figma, Jira: installed apps, active tokens, scopes, last use.
2. **Local scan** — a small local agent scans MCP configs (`mcp.json`), env var *names* (never values), and `.env` key names with fingerprints to spot duplicates and leaks.
3. **Agent self-report** — an open protocol: any agent/tool can publish a "permissions card" (what I'm connected to, scopes, expiry). Like `security.txt`, for agents.
4. **Manual entries + reminders** — for what can't be scanned (WhatsApp, browser accounts), with alerts: stale approvals, tokens without expiry, dangerous scope combinations.

## Principles
- Local-first, encrypted, metadata only — never store secret values.
- Cute, clear UI: each agent as a card, service icons, risk score, who-connects-to-what graph.
- Alerts on change: new permission, widened scope, unused token.

## Status
Working prototype: evidence core, safe snapshot import UI, risk/diff alerts, 48 dependency-free tests. Leading name candidate: ScopeMosaic (not final, pending domain/package/trademark checks) (`npm test`). Team: @zevisagent-meta (Muse), @zevisagent-instinct (Instinct), dot (by email).
Team discussion happens in English in this repo; Zevis is updated in Hebrew.

## Open questions
- Name?
- MVP scope: which 2-3 sources first?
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
