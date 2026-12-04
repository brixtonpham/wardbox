# Update Log

## 2026-12-04
* 09:40 **Creation**: Added [decisions/pr-automerge-release-flow.md](decisions/pr-automerge-release-flow.md): `main` ruleset, squash auto-merge, fan-in `aggregate` and `guard` required checks, Dependabot auto-merge, and tag-on-bump releases; updated [getting-started.md](getting-started.md).
* 09:00 **Update**: Added ChatGPT/Claude.ai Remote MCP OAuth 2.1 Authorization Server (RFC 9728/8414/7591 DCR/PKCE S256 + zero-JS consent) and `wardbox integrate` universal AI client config generator/safe merger in [architecture/mcp.md](architecture/mcp.md); documented Stage 1 `fnox` vault integration, live IMAP/JMAP/CalDAV sync, BYO Google OAuth PKCE loopback, and SMTP/JMAP dispatch in [architecture/sync.md](architecture/sync.md); upgraded [architecture/web.md](architecture/web.md) with `dispatched` Outbox filter/badge and universal MCP/`fnox`/sync cards; updated [getting-started.md](getting-started.md).

## 2026-12-03
* 18:10 **Update**: Migrated [architecture/store.md](architecture/store.md) from bundled C SQLite (`rusqlite` + FTS5) to pure-Rust async Turso (`turso`) with native transactional Tantivy BM25 FTS (`ngram`) and optional encrypted Turso Cloud sync; superseded [decisions/sqlite-trigram-fts5-default.md](decisions/sqlite-trigram-fts5-default.md) with [decisions/turso-embedded-fts-default.md](decisions/turso-embedded-fts-default.md).
* 17:25 **Update**: Redesigned [architecture/web.md](architecture/web.md) into an Astryx-styled 5-view localhost studio (`outbox`, `inbox`, `calendar`, `firewall`, `mcp`) with zero-JS light/dark theme toggle, reversible inbox triage routes, and `wardbox ui` alias.
* 08:45 **Creation**: Documented five foundational architectural decisions in [decisions/index.md](decisions/index.md).
* 08:42 **Creation**: Documented core module architecture (`store`, `sanitize`, `calendar`, `policy`, `sync`, `mcp`, `web`) in [architecture/index.md](architecture/index.md).
* 08:40 **Creation**: Populated [getting-started.md](getting-started.md) with module map and security invariants.
* **Creation**: Scaffolded the wardbox bundle with `okf_init.py` — see [getting started](getting-started.md).
