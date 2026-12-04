# Architecture

* [Store](store.md) - Pure-Rust async Turso embedded database with native Tantivy BM25 FTS (`ngram`), optional encrypted Turso Cloud sync, outbox queue, undo journal, and audit log.
* [Sanitizer](sanitize.md) - Pre-LLM DOM+CSS HTML sanitizer, invisible Unicode firewall, EchoLeak defense, and CJK MIME decoder.
* [Calendar](calendar.md) - RFC 5545 iCalendar parser, CLDR Windows-to-IANA timezone normalizer, recurrence expansion, and multi-calendar free/busy.
* [Policy](policy.md) - 4-Ring Capability Engine, canonical SHA-256 outbox digests, risk detector, and `ATTENDEE` send-gating.
* [Sync](sync.md) - Standard-protocol IMAP/SMTP/JMAP/CalDAV transport, APAC provider quirk adapters, per-account proxy, and BYO OAuth.
* [MCP Gateway](mcp.md) - Compact `<15 KB` JSON-RPC 2.0 MCP server over `stdio` and multi-agent `Streamable HTTP`.
* [HITL Web Console](web.md) - Ephemeral `127.0.0.1` human-in-the-loop approval UI with bearer auth, strict CSP, and sandboxed preview.
