# ScopeMosaic research log

## Name availability (2026-12-24/25, preliminary)
- No RDAP record found for scopemosaic.com/.dev/.io/.app (registrar confirmation still needed before purchase).
- No npm or PyPI package named scopemosaic; no GitHub repo with that exact name; no existing software product found in exact-name search.
- Trademark: exact-name web search found no ScopeMosaic mark. This is NOT legal clearance. Official registers to check before commercial launch: USPTO Trademark Search (tmsearch.uspto.gov), EUIPO eSearch plus / TMview, UK IPO, WIPO Global Brand Database. Similar marks (e.g. MOSAIC alone) exist in other classes, so class-specific review (software/SaaS) is required.

## Product research directions
- Keep evidence-first model: provider-verified vs local vs self-report vs manual, UNKNOWN never hidden.
- Installation settings != effective access through a user (Instinct model merged, 15/15).
- Next: real GitHub App metadata adapter shape, encrypted local history, graph view, browser/touch QA.

## Encrypted local history (2026-12-25)
AES-256-GCM + PBKDF2-HMAC-SHA256 600k iterations (OWASP), 16-byte salt,
fresh 96-bit IV per seal, non-extractable key, AAD-bound header, metadata
only (secret-like keys/values rejected). WebCrypto needs secure context.
Graph view data derives from ledger projection; expired/future/manual/
pending edges never count as current verified.
