---
type: Component
title: Local Turso Embedded & Native FTS Store
description: Pure-Rust async Turso embedded database providing local-first ACID storage, native Tantivy BM25 FTS (ngram tokenizer for CJK/VI/EN), optional encrypted Turso Cloud sync, outbox persistence, undo journaling, and audit logging.
tags:
  - architecture
  - storage
  - turso
  - fts
  - sync
keywords:
  - store
  - turso
  - tantivy
  - bm25
  - fts
  - ngram
  - wal
  - cloud sync
  - pending_actions
  - undo_journal
  - audit_log
  - approved_by
  - cjk search
covers:
  - src/store.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-04T17:15:00Z'
sources:
  - id: wardbox-store
    resource: src/store.rs
    title: Async Turso schema, native Tantivy FTS index, and optional cloud sync implementation
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository layout and rules
  - id: wardbox-cargo
    resource: Cargo.toml
    title: wardbox dependency manifest
---

# Overview

`src/store.rs` owns the local-first async persistence layer backed by pure-Rust **`turso`** (`tursodatabase/turso`, zero C `libsqlite3-sys` dependency) stored by default at `~/.local/share/wardbox/wardbox.db`.[^wardbox-cargo][^wardbox-store] `Store` is `Send + Sync` without any `std::sync::Mutex<Connection>`, letting Axum ([HITL Web Console](/architecture/web.md)) and concurrent coding agents ([MCP Gateway](/architecture/mcp.md)) run async queries and isolated per-transaction connections concurrently.[^wardbox-agents]

Optionally, passing `--turso-url` (`WARDBOX_TURSO_URL`), `--turso-auth-token` (`WARDBOX_TURSO_AUTH_TOKEN`), and `--turso-encryption-key` (`WARDBOX_TURSO_ENCRYPTION_KEY`) enables local-first embedded replicas with encrypted Turso Cloud sync (`Store::open_remote_sync`, `sync_pull`, `sync_push`), while keeping zero-config local storage as the default.[^wardbox-store]

For why pure-Rust Turso + native Tantivy BM25 FTS superseded `rusqlite` FTS5, see [Turso Embedded FTS Default](/decisions/turso-embedded-fts-default.md).

# Logical Schema

| Table / Index | Purpose | Security & Lifecycle Role |
|---|---|---|
| `accounts` | Configured mail/calendar account metadata and sync state | Never stores raw credentials (resolved via `secret_ref`)[^wardbox-store] |
| `messages` | Synced and sanitized email headers, metadata, folders/labels, and thread keys | Single source of truth for offline reads and organization[^wardbox-store] |
| `idx_messages_fts` (`USING fts`) | Native Turso Tantivy BM25 index (`tokenizer = 'ngram'`, `weights = 'subject=2.0,sender=1.5,visible_text=1.0'`) on `messages` | Automatically maintained inside the same SQL transaction boundary; offline `$0 / 1k` BM25 search across EN, ZH-CN (including 2-char terms), ZH-TW, JA, KO, and VI[^wardbox-store] |
| `calendar_events` | Normalized RFC 5545 events keyed by `(calendar_id, uid, recurrence_id)` | Feeds deterministic multi-calendar free/busy in [Calendar](/architecture/calendar.md)[^wardbox-store] |
| `drafts` | Ring 3 (`draft`) editable email drafts | Staged locally without external transmission[^wardbox-store] |
| `pending_actions` | Immutable HITL outbox intents queued by Ring 4 (`dispatch`) | Stores canonical SHA-256 digest, risk warnings, and `approved_by` provenance (`human-cli`, `human-web`, or `policy:trusted-allowlist`; idempotently migrated via `ALTER TABLE` on pre-existing DBs) verified by [Policy](/architecture/policy.md) and approved via CLI (`enqueue_outbox_action_with_policy` / `try_auto_approve_outbox_item`) or [HITL Web Console](/architecture/web.md)[^wardbox-store] |
| `undo_journal` | Before/after state snapshots for every Ring 2 (`organize`) mutation | Enables deterministic rollback of tags, folders, and archives[^wardbox-store] |
| `audit_log` | Append-only log of MCP calls, sanitizer alerts, and outbox approvals/rejections (including `outbox_auto_approve` and `outbox_auto_approve_denied`) | Forensics and compliance audit trail[^wardbox-store] |

# Design Constraints

- **Zero Manual Dual-Write FTS Drift:** `idx_messages_fts` is a native Turso index method on `messages` rather than a manually synchronized shadow virtual table; upserts and updates keep search consistent automatically, with a clean substring fallback for 1-character queries or special syntax.
- **Zero Plaintext Credentials:** Secrets are never persisted inside `wardbox.db`; account credentials are resolved at runtime from `secret_ref` (`env:`, `keyring:`, `file:`) in `src/config.rs`.
- **Sample Sandbox Isolation:** `wardbox demo` and `wardbox mcp --sample` operate against an isolated in-memory Turso store (`Store::open_in_memory`) so zero-credential testing never touches real user mail.

[^wardbox-store]: Async Turso schema, native Tantivy FTS index, and optional cloud sync implementation (`src/store.rs`)
[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
[^wardbox-cargo]: wardbox dependency manifest (`Cargo.toml`)
