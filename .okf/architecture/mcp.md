---
type: Component
title: Compact MCP JSON-RPC 2.0 Gateway
description: Multi-agent MCP server (<15 KB tools/list schema) speaking JSON-RPC 2.0 over stdio and Streamable HTTP with ring-filtered tools and cross-domain Mail+Calendar scheduling.
tags:
  - architecture
  - mcp
  - json-rpc
  - agents
keywords:
  - mcp
  - json-rpc
  - stdio
  - streamable http
  - tools/list
  - schema budget
  - mail_calendar_schedule_assist
  - claude code
  - openclaw
  - codex
  - opencode
  - cursor
covers:
  - src/mcp.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-03T08:42:00Z'
sources:
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository layout and rules
---

# Overview

`src/mcp.rs` implements a compact MCP JSON-RPC 2.0 server supporting protocol revisions `2025-06-18`, `2025-03-26`, and `2024-11-05` over both `stdio` (single-session agent spawn) and local `Streamable HTTP` (concurrent multi-agent daemon).[^wardbox-agents]

For why wardbox uses a compact protocol surface instead of mirroring raw provider REST endpoints, see [Custom Compact MCP Protocol](/decisions/custom-compact-mcp-protocol.md).

# Design Invariants

- **Strict `<15 KB` Schema Budget:** The serialized `tools/list` payload stays strictly under `15 KB` (compared to Google Hosted Workspace MCP's `551 KB`), preserving agent context windows.[^wardbox-agents]
- **Ring-Filtered Discovery:** Tools above the active `CapabilityRing` (from [Policy](/architecture/policy.md)) are omitted from `tools/list` AND rejected at execution time. Default ring is `read`.
- **Forbidden Tools:** `EXPUNGE`, permanent delete, direct send, and outbox approval tools are never exposed via MCP.[^wardbox-agents]
- **Cross-Domain Primitives:** Exposes `mail_calendar_schedule_assist` to bridge sanitized email threads from [Store](/architecture/store.md) + [Sanitizer](/architecture/sanitize.md) with deterministic free/busy windows from [Calendar](/architecture/calendar.md), attendee-free tentative holds, and staged draft replies.
- **Zero-Credential Sandbox:** Launching with `--sample` serves the preloaded demo corpus (EN/ZH/TW mail, recurring calendar conflicts, and 3 live indirect prompt-injection attacks) without touching real accounts.

[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
