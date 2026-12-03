---
type: Decision
title: Custom Compact MCP Protocol (<15 KB Schema)
description: Expose a small, ring-filtered JSON-RPC 2.0 MCP surface strictly under 15 KB over stdio and Streamable HTTP rather than mirroring giant per-endpoint provider APIs.
tags:
  - decision
  - mcp
  - performance
  - agents
keywords:
  - mcp
  - schema size
  - tools/list
  - json-rpc
  - stdio
  - streamable http
  - context window
  - schedule assist
covers:
  - src/mcp.rs
  - docs/mcp-configs.md
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-03T08:43:00Z'
sources:
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository layout and rules
---

# Context

Cloud-hosted Workspace MCP servers inject `551 KB` of `tools/list` JSON into an agent's context window before the first user turn, while raw REST CLI wrappers expose hundreds of fine-grained provider endpoints and break under Google's February 1, 2027 Workspace REST API cutoff. Furthermore, MCP Elicitation is not universally supported across Claude Code, OpenClaw, Codex, OpenCode, and Cursor.

# Decision

Implement a self-contained, zero-`unsafe` JSON-RPC 2.0 MCP gateway in [MCP Gateway](/architecture/mcp.md) supporting protocol revisions `2025-06-18`, `2025-03-26`, and `2024-11-05` over both `stdio` and concurrent `Streamable HTTP`, enforcing:[^wardbox-agents]

1. **Strict `<15 KB` `tools/list` schema budget** so context-window overhead stays negligible.
2. **Ring-filtered tool registration** so higher-privilege tools are invisible when running under lower rings (default `read`).
3. **Cross-domain workflow primitives** (`mail_calendar_schedule_assist`) combining mail threads, multi-calendar free/busy, tentative holds, and staged reply drafts in one compact tool.
4. **No reliance on MCP Elicitation** for safety — approvals happen strictly out-of-band; see [Four-Ring Outbox Security](/decisions/four-ring-outbox-security.md).

# Consequences

- Works identically across Claude Code, OpenClaw, Codex, OpenCode, and Cursor (including multi-agent concurrent access via Streamable HTTP).
- Any new MCP tool added to `src/mcp.rs` must keep total serialized `tools/list` size strictly below `15 KB`.

[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
