# Decisions

* [PR Auto-Merge & Release Flow](pr-automerge-release-flow.md) - 2026-12-04: Squash-only PRs into a ruleset-protected `main` gated by the fan-in `aggregate` and `guard` checks, author or Dependabot auto-merge, and tag-on-bump releases.
* [Turso Embedded FTS Default](turso-embedded-fts-default.md) - 2026-12-03T18:10: Replace bundled C SQLite (`rusqlite` + FTS5) with pure-Rust Turso embedded SQL, native transactional Tantivy BM25 FTS (`ngram`), and optional encrypted Turso Cloud sync.
* [Four-Ring Outbox Security](four-ring-outbox-security.md) - 2026-12-03T08:45: Enforce 4 deterministic capability rings outside the LLM with an out-of-band SHA-256 HITL approval outbox and zero `EXPUNGE` tools.
* [SQLite Trigram FTS5 Default](sqlite-trigram-fts5-default.md) - 2026-12-03T08:44: *(Superseded)* Use bundled SQLite WAL + CJK/trigram FTS5 as the sole default storage and search engine instead of Tantivy or mandatory ONNX embeddings.
* [Custom Compact MCP Protocol](custom-compact-mcp-protocol.md) - 2026-12-03T08:43: Ship a compact `<15 KB` JSON-RPC 2.0 MCP gateway (`stdio` + `Streamable HTTP`) with cross-domain Mail+Calendar primitives instead of giant per-endpoint schemas.
* [Zero-CASA BYO OAuth](zero-casa-byo-oauth.md) - 2026-12-03T08:42: Never ship a shared hardcoded Google OAuth Client ID; pair zero-CASA protocols with a BYO-GCP `In Production` OAuth wizard.
* [Headless Daemon Over Desktop GUI](headless-daemon-over-gui.md) - 2026-12-03T08:41: Build a headless Rust daemon, CLI, and MCP gateway with ephemeral localhost HITL preview rather than a Tauri/GPUI desktop email client.
