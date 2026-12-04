# wardbox

Local-first Rust Mail & Calendar daemon, Unix CLI (`--json`), and prompt-injection-safe MCP gateway for AI agents (Claude Code, OpenClaw, Codex, OpenCode, Cursor).

Project knowledge lives in `.okf/`. Update it in the same change as the code it describes, and run the validator (`okf validate .okf --strict`).

## Layout

- `src/main.rs` / `src/lib.rs` — CLI entry point and library root (`#![forbid(unsafe_code)]`)
- `src/config.rs` — Account config, per-account `socks5h://`/`http://` proxy settings, 30+ global/APAC provider presets, daily sync budgets
- `src/store.rs` — Pure-Rust async Turso embedded database (`turso`) with native Tantivy BM25 FTS (`USING fts`, `ngram` tokenizer), optional encrypted Turso Cloud sync, messages, calendar events, `pending_actions` HITL outbox, `undo_journal`, append-only `audit_log`
- `src/sanitize.rs` — Pre-LLM deterministic DOM+CSS HTML sanitizer, invisible Unicode/homoglyph firewall, EchoLeak Markdown image killer, CJK MIME (`encoding_rs` + `mail-parser`) decoder
- `src/calendar.rs` — RFC 5545 iCalendar parser, CLDR Windows-to-IANA `TZID` normalizer, deterministic `RRULE` / `RECURRENCE-ID` / `EXDATE` expansion & multi-calendar free/busy calculator
- `src/policy.rs` — 4-Ring Capability Engine (`read` / `organize` / `draft` / `dispatch`), SHA-256 canonical outbox digests, recipient/BCC/secret risk detector, `ATTENDEE` send-gating
- `src/sync.rs` — Standard-protocol sync & provider quirks (Coremail RFC 2971 `IMAP ID`, `mUTF-7` folder decoding, `SASL-IR` fallback, JMAP/CalDAV HTTP transport with per-account proxy, BYO-GCP OAuth wizard)
- `src/mcp.rs` — Compact (<15 KB schema) MCP JSON-RPC 2.0 server (`2025-06-18`, `2025-03-26`, `2024-11-05`) over `stdio` and concurrent multi-agent `Streamable HTTP`, including cross-domain `mail_calendar_schedule_assist`
- `src/web.rs` — Ephemeral `127.0.0.1` localhost HITL approval console with per-run bearer token, strict HTTP CSP, and `<iframe sandbox="">` preview
- `src/demo.rs` — Zero-credential `--sample` sandbox preloaded with EN/ZH/TW mail, recurring calendar conflicts, and 3 live indirect prompt-injection attacks
- `tests/` — End-to-end integration tests (MCP stdio + HTTP, prompt-injection corpus, CJK MIME, RFC 5545 recurrence golden tests, HITL outbox & undo rollback)

## Commands

- `mise run check` — run `fmt`, `clippy --all-targets -- -D warnings`, and `cargo test`
- `mise run test` — run full Rust test suite
- `mise run demo` — run zero-credential live security & scheduling demo

## Rules

- `#![forbid(unsafe_code)]` across the entire crate.
- Never bundle a shared Google OAuth Client ID (zero CASA Tier 2 cost; use BYO GCP OAuth wizard + native IMAP/JMAP/CalDAV).
- Never expose `EXPUNGE`, permanent delete, or direct unapproved send/RSVP tools in MCP `tools/list`.
- Keep default MCP `tools/list` schema strictly under `15 KB`.
- All files, commits, and docs stay in English except intentional localized README translations (`README.zh-CN.md`, `README.zh-TW.md`).
