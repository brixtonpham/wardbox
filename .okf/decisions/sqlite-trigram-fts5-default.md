---
type: Decision
title: SQLite Trigram FTS5 as Sole Default Search Engine
description: Use bundled SQLite WAL with trigram + unicode61 FTS5 as the sole default storage and CJK-capable search engine instead of Tantivy or mandatory local ONNX embeddings.
tags:
  - decision
  - storage
  - search
  - cjk
keywords:
  - sqlite
  - fts5
  - trigram
  - unicode61
  - tantivy
  - fastembed
  - onnx
  - cjk
  - wal
covers:
  - src/store.rs
  - Cargo.toml
status: deprecated
generated:
  by: human:brixtonpham
  at: '2026-12-03T18:10:00Z'
sources:
  - id: wardbox-cargo
    resource: Cargo.toml
    title: wardbox crate dependencies
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository layout and rules
---

# Context

> **Superseded (2026-12-03):** Replaced by [Turso Embedded FTS Default](/decisions/turso-embedded-fts-default.md), which eliminates C `rusqlite`/`libsqlite3-sys` in favor of pure-Rust Turso with native transactional Tantivy BM25 FTS (`ngram` tokenizer) and optional encrypted Turso Cloud sync.

Local mail search architectures typically choose among three options:
- **SQLite FTS5 (`unicode61` alone):** Tiny binary and ACID transactions, but fails on unsegmented Chinese, Japanese, and Korean queries.
- **Tantivy:** Fast full-text engine, but introduces a second storage engine with dual-source-of-truth sync complexity against SQLite metadata.
- **Local vector embeddings (`fastembed-rs` / ONNX Runtime):** Adds `30–60 MB` binary weight, heavy RAM consumption, and an initial-sync CPU cliff.

# Decision

Ship bundled `rusqlite` in **WAL mode** with **FTS5 (`trigram` + `unicode61`)** as the sole default storage and search engine in [Store](/architecture/store.md).[^wardbox-cargo][^wardbox-agents] Any future semantic/vector search must remain strictly opt-in behind a Cargo feature flag rather than bundled in the default binary.

# Consequences

- Single-file ACID store (`wardbox.db`) with zero dual-index drift and concurrent multi-agent reads.
- Native offline CJK (Simplified Chinese, Traditional Chinese, Japanese, Korean) plus Latin/Vietnamese search at `$0 / 1k` queries with no external dictionaries, Docker containers, or model downloads.

[^wardbox-cargo]: wardbox crate dependencies (`Cargo.toml`)
[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
