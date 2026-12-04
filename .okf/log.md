# Update Log

## 2026-12-03
* 18:10 **Update**: Migrated [architecture/store.md](architecture/store.md) from bundled C SQLite (`rusqlite` + FTS5) to pure-Rust async Turso (`turso`) with native transactional Tantivy BM25 FTS (`ngram`) and optional encrypted Turso Cloud sync; superseded [decisions/sqlite-trigram-fts5-default.md](decisions/sqlite-trigram-fts5-default.md) with [decisions/turso-embedded-fts-default.md](decisions/turso-embedded-fts-default.md).
* 17:25 **Update**: Redesigned [architecture/web.md](architecture/web.md) into an Astryx-styled 5-view localhost studio (`outbox`, `inbox`, `calendar`, `firewall`, `mcp`) with zero-JS light/dark theme toggle, reversible inbox triage routes, and `wardbox ui` alias.
* 08:45 **Creation**: Documented five foundational architectural decisions in [decisions/index.md](decisions/index.md).
* 08:42 **Creation**: Documented core module architecture (`store`, `sanitize`, `calendar`, `policy`, `sync`, `mcp`, `web`) in [architecture/index.md](architecture/index.md).
* 08:40 **Creation**: Populated [getting-started.md](getting-started.md) with module map and security invariants.
* **Creation**: Scaffolded the wardbox bundle with `okf_init.py` — see [getting started](getting-started.md).
