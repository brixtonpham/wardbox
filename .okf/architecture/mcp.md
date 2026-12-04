---
type: Component
title: Compact MCP JSON-RPC 2.0 Gateway, Remote OAuth 2.1 & Universal Client Integration
description: Multi-agent MCP server (<5 KB read / <15 KB full tools/list schema) speaking JSON-RPC 2.0 over stdio and Streamable HTTP with built-in OAuth 2.1 Authorization Server (RFC 9728/8414/7591/PKCE S256), ring-filtered tools, cross-domain scheduling, and universal AI client config integration.
tags:
  - architecture
  - mcp
  - json-rpc
  - oauth
  - agents
keywords:
  - mcp
  - json-rpc
  - stdio
  - streamable http
  - oauth 2.1
  - pkce
  - rfc 9728
  - rfc 8414
  - rfc 7591
  - tools/list
  - schema budget
  - mail_calendar_schedule_assist
  - wardbox integrate
  - claude code
  - claude desktop
  - gemini cli
  - agy
  - chatgpt
  - openclaw
  - codex
  - opencode
  - cursor
  - fnox
  - yolo-safe
  - auto-approve-trusted
covers:
  - src/mcp.rs
  - src/integrate.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-04T17:15:00Z'
sources:
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository layout and rules
---

# Overview

`src/mcp.rs` implements a compact MCP JSON-RPC 2.0 server supporting protocol revisions `2025-06-18`, `2025-03-26`, and `2024-11-05` over both `stdio` (single-session agent spawn) and concurrent `Streamable HTTP` (local daemon or HTTPS-tunneled remote connector), paired with `src/integrate.rs` for one-command client setup (`wardbox integrate`).[^wardbox-agents]

For why wardbox uses a compact protocol surface instead of mirroring raw provider REST endpoints, see [Custom Compact MCP Protocol](/decisions/custom-compact-mcp-protocol.md).

# Design Invariants

- **Strict `<15 KB` Schema Budget:** The serialized `tools/list` payload stays strictly under `5 KB` for read-only and under `15 KB` for full dispatch (compared to Google Hosted Workspace MCP's `551 KB`), preserving agent context windows.[^wardbox-agents]
- **Ring-Filtered Discovery:** Tools above the active `CapabilityRing` (from [Policy](/architecture/policy.md)) are omitted from `tools/list` AND rejected at execution time. Default ring is `read`.
- **Forbidden Tools:** `EXPUNGE`, permanent delete, direct send, and outbox approval tools are never exposed via MCP.[^wardbox-agents]
- **Opt-In Trusted Auto-Approve (`McpServer::with_trusted_auto_approve`):** Passing `--auto-approve-trusted` to `wardbox mcp` loads `trusted_recipients` from `config.toml` (failing closed with a warning on `stderr` if missing/empty so `stdout` JSON-RPC framing stays intact) and lets `outbox_enqueue_send` delegate to `Store::enqueue_outbox_action_with_policy`. Adds zero tools and zero bytes to `tools/list`.[^wardbox-agents]
- **Cross-Domain Primitives:** Exposes `mail_calendar_schedule_assist` to bridge sanitized email threads from [Store](/architecture/store.md) + [Sanitizer](/architecture/sanitize.md) with deterministic free/busy windows from [Calendar](/architecture/calendar.md), attendee-free tentative holds, and staged draft replies.
- **Zero-Credential Sandbox:** Launching with `--sample` serves the preloaded demo corpus (EN/ZH/TW mail, recurring calendar conflicts, and 3 live indirect prompt-injection attacks) without touching real accounts.

# Remote MCP OAuth 2.1 Authorization Server

When exposed over an HTTPS tunnel (Cloudflare Tunnel, Tailscale Funnel, or reverse proxy) with `--public-url <URL>` (or `WARDBOX_MCP_PUBLIC_URL`), Streamable HTTP exposes standard MCP OAuth 2.1 endpoints for **ChatGPT Web/Desktop Custom Connectors** and **Claude.ai Remote Connectors**:[^wardbox-agents]

- `GET /.well-known/oauth-protected-resource` (RFC 9728) and `401` `WWW-Authenticate: Bearer resource_metadata="<base>/.well-known/oauth-protected-resource"` on unauthenticated `GET`/`POST /mcp`.
- `GET /.well-known/oauth-authorization-server` (RFC 8414) advertising authorization, token, and DCR endpoints with `code_challenge_methods_supported: ["S256"]` and `token_endpoint_auth_methods_supported: ["none"]`.
- `POST /oauth/register` (RFC 7591 Dynamic Client Registration) validating `https://` or loopback `http://127.0.0.1` / `http://localhost` redirect URIs.
- `GET/POST /oauth/authorize` rendering a zero-JS Astryx consent page (`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`) that verifies the per-run local `unlock_token` in constant time and issues a 5-minute one-time code.
- `POST /oauth/token` verifying `BASE64URL_NOPAD(SHA256(code_verifier)) == code_challenge` in constant time, burning the one-time code, and issuing an opaque Bearer `access_token` accepted alongside the startup static Bearer token on `GET`/`POST /mcp`.

# Universal AI Client Integration (`src/integrate.rs`)

`wardbox integrate <target> [--ring ...] [--with-fnox] [--yolo-safe] [--write] [--output PATH] [--json]` generates or safely merges MCP entries for 10 targets (`claude-code`, `claude-desktop`, `gemini-cli`, `agy`, `codex`, `opencode`, `cursor`, `openclaw`, `chatgpt`, `fnox`) plus `all`. `--with-fnox` wraps stdio launch in `fnox exec -- wardbox mcp --ring <ring>`, `--write` preserves all existing sibling servers and top-level keys in target JSON/TOML files, and `--yolo-safe` emits per-client autonomous launch commands (`claude --dangerously-skip-permissions`, `codex --yolo`, `agy --dangerously-skip-permissions`, `gemini --yolo`, `opencode`, `openclaw`, `cursor`, `claude-desktop`) plus Rust 4-ring boundary reminders while keeping `--ring` pinned and never injecting `--auto-approve-trusted`.[^wardbox-agents]

[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
