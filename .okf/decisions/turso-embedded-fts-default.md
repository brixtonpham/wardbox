---
type: Decision
title: Pure-Rust Turso Embedded Engine with Native Tantivy FTS Default
description: Replace bundled C SQLite (rusqlite + FTS5) with pure-Rust Turso embedded SQL, native transactional Tantivy BM25 FTS (ngram tokenizer), and optional encrypted Turso Cloud sync.
tags:
  - decision
  - storage
  - search
  - turso
  - cjk
  - sync
keywords:
  - turso
  - rusqlite
  - sqlite
  - fts
  - tantivy
  - bm25
  - ngram
  - cjk
  - pure-rust
  - cloud sync
  - local-first
covers:
  - src/store.rs
  - Cargo.toml
  - src/main.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-03T18:10:00Z'
sources:
  - id: wardbox-cargo
    resource: Cargo.toml
    title: wardbox crate dependencies
  - id: wardbox-store
    resource: src/store.rs
    title: Async Turso store and native Tantivy FTS implementation
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository layout and rules
---

# Context

The initial `v0.1` store used bundled `rusqlite` (`libsqlite3-sys`, C SQLite) with a manually synchronized `messages_fts` FTS5 `trigram` virtual table wrapped behind `std::sync::Mutex<Connection>` (see superseded decision [SQLite Trigram FTS5 Default](/decisions/sqlite-trigram-fts5-default.md)). That setup carried three structural limitations:

- **C Build & Mutex Bottleneck:** Bundling C `libsqlite3-sys` required a C toolchain in every build and forced blocking `std::sync::Mutex` locking inside async Axum and MCP handlers.
- **Manual Dual-Write FTS & 3-Char Trigram Floor:** `messages_fts` required manual `DELETE`/`INSERT` dual-writes on every message upsert, and SQLite's `trigram` tokenizer cannot match 2-character CJK words (e.g., `"预算"`) natively without scanning all rows in Rust.
- **No Built-In Multi-Device Sync Path:** Syncing an encrypted local mail/audit store across machines required building a custom replication layer.

# Decision

Adopt pure-Rust **`turso`** (`features = ["fts", "pure-rust-crypto", "sync", "tls-ring"]`, `default-features = false` to avoid C `mimalloc` global-allocator hijack) as the sole embedded SQL engine in [Store](/architecture/store.md):[^wardbox-cargo][^wardbox-store]

1. **Async, Mutex-Free `Store`:** Use `turso::Database` and `turso::Connection` directly (`Send + Sync`), opening isolated connections from the database handle for atomic multi-statement transactions (`tag_message`, `archive_message`, `undo`).
2. **Native Transactional Tantivy BM25 FTS (`USING fts`):** Index `messages (subject, sender, visible_text)` directly with `tokenizer = 'ngram'` (2–3 character n-grams) and weighted BM25 scoring (`subject=2.0,sender=1.5,visible_text=1.0`), eliminating manual `messages_fts` shadow tables while natively indexing 2-char CJK (`"预算"`), 4-char CJK (`"安全审计"`), Traditional Chinese (`"繁體中文"`), Vietnamese (`"kiểm thử"`), and English (`"budget"`), with a safe substring fallback for 1-character queries or special syntax.
3. **Optional Encrypted Turso Cloud Sync:** Expose `--turso-url` (`WARDBOX_TURSO_URL`), `--turso-auth-token`, and `--turso-encryption-key` via `turso::sync::Builder::new_remote`, while keeping zero-config local-first storage as the default.
4. **Rust 1.100 Compatibility:** Pin `turso = "0.9.0-pre.8"` (which resolves upstream `tursodatabase/turso#12747`, where `turso_core 0.8.4` failed to compile under Rust 1.100 due to `Vec::new_in` method-resolution shadowing).

# Consequences

- Zero `rusqlite` or `libsqlite3-sys` C SQLite dependencies in `Cargo.lock`, while preserving `#![forbid(unsafe_code)]` across the entire `wardbox` crate.[^wardbox-agents]
- Native BM25 relevance ranking and 2-char CJK matching inside a single transactional engine (`wardbox.db`) with no dual-index drift and `$0 / 1k` offline search cost.
- Optional end-to-end encrypted cloud sync without adding any mandatory external service or running infra cost for local-only users.

[^wardbox-cargo]: wardbox crate dependencies (`Cargo.toml`)
[^wardbox-store]: Async Turso store and native Tantivy FTS implementation (`src/store.rs`)
[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
