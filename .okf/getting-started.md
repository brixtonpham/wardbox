---
type: Reference
title: wardbox Overview & Getting Started
description: Core purpose, repository layout, build commands, and security invariants for wardbox.
tags:
  - overview
  - architecture
  - security
keywords:
  - wardbox
  - mail
  - calendar
  - mcp
  - prompt-injection
  - hitl
  - turso
  - fts
  - rust
  - yolo-safe
  - trusted_recipients
  - microsoft-graph
  - ics-feed
  - apple-calendar
covers:
  - Cargo.toml
  - AGENTS.md
  - mise.toml
  - .github/**
  - src/lib.rs
  - src/main.rs
  - src/config.rs
  - src/demo.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-04T17:15:00Z'
sources:
  - id: wardbox-cargo
    resource: Cargo.toml
    title: wardbox crate manifest
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository rules and layout
---

# Overview

`wardbox` is a single-binary, local-first Rust Mail & Calendar daemon, Unix CLI (`--json`), and prompt-injection-safe MCP gateway targeting Claude Code, Claude Desktop, Gemini CLI, Antigravity (`agy`), Codex, OpenCode, Cursor, OpenClaw, and ChatGPT/Claude.ai Remote Connectors (OAuth 2.1), with native `fnox` secret vault integration.[^wardbox-agents] It runs with `#![forbid(unsafe_code)]` on Rust 1.88+ and is dual-licensed under `MIT OR Apache-2.0` with zero CLA.[^wardbox-cargo]

# Module Map

| Module | Concept | Primary Responsibility |
|---|---|---|
| `src/store.rs` | [Store](/architecture/store.md) | Pure-Rust async Turso embedded DB + native Tantivy BM25 FTS (`ngram`), optional encrypted Turso Cloud sync, `pending_actions` (`pending`/`approved`/`dispatched`/`rejected` + `approved_by`), `undo_journal`, `audit_log` |
| `src/sanitize.rs` | [Sanitizer](/architecture/sanitize.md) | Pre-LLM DOM+CSS firewall, invisible Unicode/homoglyph stripping, EchoLeak killer, CJK MIME decoding |
| `src/calendar.rs` | [Calendar](/architecture/calendar.md) | RFC 5545, Microsoft Graph & Apple Calendar JSON parsers, CLDR Windows-to-IANA `TZID` normalization, deterministic `RRULE`/`EXDATE` free/busy |
| `src/policy.rs` | [Policy](/architecture/policy.md) | 4-Ring Capability Engine (`read`, `organize`, `draft`, `dispatch`), SHA-256 digests, risk warnings, `ATTENDEE` gating, fail-closed `trusted_recipients` auto-approve policy |
| `src/sync.rs` / `src/dispatch.rs` | [Sync](/architecture/sync.md) | Live IMAP/JMAP/CalDAV (incl. Google CalDAV OAuth2), Outlook/M365 Graph (`wardbox auth microsoft`), `.ics`/`webcal://` feeds, macOS Apple Calendar (`--apple-calendar`), `fnox:<KEY>` vault refs, APAC quirks, per-account `socks5h://` proxy, BYO Google/Entra PKCE loopback, and pure-Rust SMTP/JMAP outbox dispatch |
| `src/mcp.rs` / `src/integrate.rs` | [MCP Gateway](/architecture/mcp.md) | Compact `<15 KB` JSON-RPC 2.0 server (`stdio` + `Streamable HTTP`, optional `--auto-approve-trusted`), built-in Remote MCP OAuth 2.1 Authorization Server, cross-domain scheduling, and `wardbox integrate` (`--yolo-safe`, `--with-fnox`, `--write`) safe JSON/TOML merger |
| `src/web.rs` | [HITL Web Console](/architecture/web.md) | Ephemeral `127.0.0.1` Astryx Studio (`Outbox` incl. `dispatched` filter and `approved_by` provenance, `Inbox`, `Calendar`, `Firewall`, `MCP` universal setup cards) with per-run bearer token, strict zero-JS CSP, and `<iframe sandbox="">` |

# Non-Negotiable Invariants

1. `#![forbid(unsafe_code)]` across the entire crate.[^wardbox-cargo]
2. Never bundle a shared Google or Microsoft OAuth Client ID; see [Zero-CASA BYO OAuth](/decisions/zero-casa-byo-oauth.md).
3. Never expose `EXPUNGE`, permanent delete, or direct unapproved send/RSVP/approve tools in MCP `tools/list`; `--yolo-safe` never escalates rings and `--auto-approve-trusted` is strictly opt-in and fail-closed. See [Four-Ring Outbox Security](/decisions/four-ring-outbox-security.md).
4. Keep default MCP `tools/list` schema strictly under `15 KB`; see [Custom Compact MCP Protocol](/decisions/custom-compact-mcp-protocol.md).
5. `main` takes changes only through squash-merged PRs that pass the `aggregate` and `guard` checks; see [PR Auto-Merge & Release Flow](/decisions/pr-automerge-release-flow.md).
6. Default local storage & search uses pure-Rust Turso embedded SQL + native Tantivy BM25 FTS (`ngram`) with optional encrypted Turso Cloud sync and zero mandatory vector runtimes; see [Turso Embedded FTS Default](/decisions/turso-embedded-fts-default.md).

# Verification Commands

```bash
mise run check   # cargo fmt --check, clippy --all-targets -- -D warnings, cargo test
mise run guard   # AI attribution, gitleaks secret scan, okf validate --strict
mise run pr      # push, open the PR, enable squash auto-merge
mise run demo    # zero-credential live security and scheduling sandbox
```

[^wardbox-cargo]: wardbox crate manifest (`Cargo.toml`)
[^wardbox-agents]: wardbox repository rules and layout (`AGENTS.md`)
