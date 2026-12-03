# Changelog

All notable changes to `wardbox` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-03

### Added

- **Local-First Mail & Calendar Store (`SQLite WAL + FTS5`)**
  - Single-file SQLite WAL database supporting concurrent multi-agent reads and writes without exclusive single-client locks.
  - CJK-aware FTS5 (`trigram` + `unicode61`) full-text search across English, Simplified Chinese, Traditional Chinese, Japanese, Korean, and Vietnamese messages.
  - Local `undo_journal` for reversible organization actions and an append-only `audit_log` for agent tool calls and outbox decisions.
- **4-Ring Capability Security Firewall & HITL Outbox**
  - Deterministic capability rings enforced outside the LLM (`read` default, `organize`, `draft`, `dispatch`).
  - Zero `EXPUNGE`, permanent delete, or direct unapproved send/RSVP tools exposed in MCP `tools/list`.
  - Immutable outbox intents stamped with canonical SHA-256 digests (`From`, `To`, `Cc`, `Bcc`, subject, body, attachment hashes) and risk flags for unknown external recipients, `Bcc` headers, and high-entropy secrets.
  - `ATTENDEE` send-gating for calendar writes so tentative holds never silently dispatch external invites.
- **Pre-LLM Prompt-Injection & CJK MIME Sanitizer**
  - Real DOM + inline-CSS sanitizer (`scraper` + `ammonia`) stripping `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, zero-contrast text, HTML comments, remote tracking pixels, and Markdown image links (`![...](https://...)` GET exfiltration defense).
  - Invisible Unicode firewall stripping Unicode Tags (`U+E0000..=U+E007F`), Variation Selectors (`U+E0100..=U+E01EF`), zero-width characters, and bidi overrides, with homoglyph-safe `<<untrusted ...>>` boundary framing and `sanitization_alert` flags.
  - Pre-parse CJK MIME normalization via `encoding_rs` + `mail-parser` (`GB18030` promotion for `gb2312`/`gbk`/`x-gbk`, `Big5`, tolerant RFC 2047 filename decoding).
- **Deterministic Calendar & Cross-Domain Engine**
  - RFC 5545 iCalendar parser with CLDR Windows-to-IANA `TZID` normalization, deterministic `RRULE` / `RECURRENCE-ID` / `EXDATE` expansion, and multi-calendar free/busy calculation.
  - Cross-domain `mail_calendar_schedule_assist` MCP tool linking email threads, free/busy windows, tentative holds, and staged reply drafts.
- **Compact MCP Gateway (`stdio` + `Streamable HTTP`) & Unix CLI**
  - Compact `<15 KB` JSON-RPC 2.0 MCP surface supporting protocol revisions `2025-06-18`, `2025-03-26`, and `2024-11-05` for Claude Code, OpenClaw, Codex, OpenCode, and Cursor.
  - Machine-readable Unix CLI (`--json`) for search, thread inspection, calendar free/busy, outbox approval/rejection, undo rollback, and sync management.
- **Ephemeral Localhost HITL Approval Console**
  - Optional `127.0.0.1` web console protected by a per-run bearer token, strict HTTP `Content-Security-Policy`, and `<iframe sandbox="">` email preview.
- **Provider Presets, Per-Account Proxies & Zero-Credential Demo**
  - 30+ global and APAC presets (Gmail BYO OAuth, Fastmail, Stalwart, iCloud, Proton Bridge, Outlook, 163, QQ, WeCom, Feishu, DingTalk) with Coremail RFC 2971 `IMAP ID`, `mUTF-7`, and `SASL-IR` compatibility handling.
  - Per-account `socks5h://` / `socks5://` / `http://` proxy routing that preserves `127.0.0.1` OAuth loopback callbacks.
  - Zero-credential `wardbox demo` and `wardbox mcp --sample` sandbox preloaded with multilingual mail, recurring calendar conflicts, and 3 live indirect prompt-injection test cases.
  - Built strictly with `#![forbid(unsafe_code)]` and dual-licensed under MIT OR Apache-2.0 (zero CLA).
