---
type: Component
title: Local SQLite WAL & FTS5 Store
description: Single-file bundled SQLite WAL database providing concurrent multi-agent reads, CJK-aware FTS5 search, outbox persistence, undo journaling, and audit logging.
tags:
  - architecture
  - storage
  - sqlite
  - fts5
keywords:
  - store
  - sqlite
  - wal
  - fts5
  - trigram
  - unicode61
  - pending_actions
  - undo_journal
  - audit_log
  - cjk search
covers:
  - src/store.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-03T08:42:00Z'
sources:
  - id: wardbox-store
    resource: src/store.rs
    title: SQLite WAL schema and FTS5 trigram index implementation
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository layout and rules
  - id: wardbox-cargo
    resource: Cargo.toml
    title: wardbox dependency manifest
---

# Overview

`src/store.rs` owns the local-first persistence layer backed by bundled `rusqlite` (`SQLite` in WAL mode) stored by default at `~/.local/share/wardbox/wardbox.db`.[^wardbox-cargo][^wardbox-store] Running SQLite in WAL mode allows multiple coding agents (Claude Code, OpenClaw, Codex, OpenCode, Cursor) to query mail and calendar data concurrently without hitting exclusive single-client file locks.[^wardbox-agents]

For why SQLite WAL + trigram FTS5 was selected over Tantivy or mandatory ONNX embeddings, see [SQLite Trigram FTS5 Default](/decisions/sqlite-trigram-fts5-default.md).

# Logical Schema

| Table / Virtual Table | Purpose | Security & Lifecycle Role |
|---|---|---|
| `accounts` | Configured mail/calendar account metadata and sync state | Never stores raw credentials (resolved via `secret_ref`)[^wardbox-store] |
| `messages` | Synced and sanitized email headers, metadata, folders/labels, and thread keys | Single source of truth for offline reads and organization[^wardbox-store] |
| `messages_fts` (`FTS5`) | Full-text index (`tokenize='trigram'`) over `subject`, `sender`, and `body` | Offline `$0 / 1k` search across EN, ZH-CN, ZH-TW, JA, KO, and VI[^wardbox-store] |
| `calendar_events` | Normalized RFC 5545 events keyed by `(calendar_id, uid, recurrence_id)` | Feeds deterministic multi-calendar free/busy in [Calendar](/architecture/calendar.md)[^wardbox-store] |
| `drafts` | Ring 3 (`draft`) editable email drafts | Staged locally without external transmission[^wardbox-store] |
| `pending_actions` | Immutable HITL outbox intents queued by Ring 4 (`dispatch`) | Stores canonical SHA-256 digest and risk warnings verified by [Policy](/architecture/policy.md) and approved via CLI or [HITL Web Console](/architecture/web.md)[^wardbox-store] |
| `undo_journal` | Before/after state snapshots for every Ring 2 (`organize`) mutation | Enables deterministic rollback of tags, folders, and archives[^wardbox-store] |
| `audit_log` | Append-only log of MCP calls, sanitizer alerts, and outbox approvals/rejections | Forensics and compliance audit trail[^wardbox-store] |

# Design Constraints

- **No Dual-Index Drift:** All FTS5 indexes live in the same SQLite transaction boundary as `messages`.
- **Zero Plaintext Credentials:** Secrets are never persisted inside `wardbox.db`; account credentials are resolved at runtime from `secret_ref` (`env:`, `keyring:`, `file:`) in `src/config.rs`.
- **Sample Sandbox Isolation:** `wardbox demo` and `wardbox mcp --sample` operate against an isolated temporary/in-memory sandbox store so zero-credential testing never touches real user mail.

[^wardbox-store]: SQLite WAL schema and FTS5 trigram index implementation (`src/store.rs`)
[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
[^wardbox-cargo]: wardbox dependency manifest (`Cargo.toml`)
