---
type: Component
title: Ephemeral Localhost Console (Astryx-Styled 5-View Studio)
description: Ephemeral 127.0.0.1 Axum web studio for out-of-band human inspection, Inbox/Calendar browsing, Firewall/Undo auditing, and Ring 4 outbox approval, hardened with per-run bearer token, zero-JS strict CSP, and sandboxed iframe preview.
tags:
  - architecture
  - security
  - web
  - hitl
keywords:
  - web console
  - localhost
  - axum
  - hitl
  - outbox approval
  - inbox reader
  - calendar agenda
  - bearer token
  - csp
  - iframe sandbox
  - html preview
  - wardbox ui
covers:
  - src/web.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-04T09:00:00Z'
sources:
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository layout and rules
  - id: wardbox-cargo
    resource: Cargo.toml
    title: wardbox dependency manifest
---

# Overview

`src/web.rs` provides an optional, ephemeral localhost (`127.0.0.1`) HTTP console built on `axum` — launched via `wardbox ui` or `wardbox web` — so humans can inspect `ammonia`-sanitized emails, browse expanded RFC 5545 calendar agendas and free/busy slots, audit firewall detections and reversible undo logs, verify Ring 0–4 MCP readiness, and approve or reject queued Ring 4 (`dispatch`) outbox intents out-of-band in their own browser — without maintaining a Tauri or GPUI desktop GUI.[^wardbox-agents][^wardbox-cargo]

For why wardbox avoids shipping a desktop GUI client, see [Headless Daemon Over Desktop GUI](/decisions/headless-daemon-over-gui.md).

# Views & Routes

All state-changing routes require POST with the per-run bearer token (query parameter or `Authorization: Bearer`) and redirect cleanly back to the active view and `?theme=light|dark` state with zero client-side JavaScript:

| View / Route | Purpose |
|---|---|
| `/?view=outbox` (`POST /outbox/{id}/approve`, `/reject`) | Human-first "Waiting to Send" approval console (`Approve & Send` / `Block & Delete`) with status filters (`all`, `pending`, `approved`, `dispatched`, `rejected`), plain-English risk summaries (with deterministic rule codes), collapsible SHA-256 fingerprint details, and `<iframe sandbox="">` preview |
| `/?view=inbox` (`POST /inbox/{id}/archive`, `/tag`) | Split-pane mailbox with live Turso FTS BM25 CJK/EN search + latency readout, human-readable blocked AI trap banners, and reversible Archive/Tag triage |
| `/?view=calendar` | Pure-CSS visual hourly "Combined Day Timeline" (08:00–19:00) merging Work + Personal calendars with highlighted green open slots, collapsible 14-day RFC 5545 agenda with CLDR timezone badges, `RECURRENCE-ID` override pills, and `.ics` external-invite advisories |
| `/?view=firewall` (`POST /undo/{id}`) | Consolidated pre-LLM firewall alerts, 1-click reversible Undo Journal, and local audit log |
| `/?view=mcp` | 4-Ring Capability Security Matrix, live MCP `tools/list` schema size comparison against Google's 551 KB baseline, universal client integration cards (Claude Code/Desktop, Gemini CLI/Antigravity `agy`, Codex, ChatGPT/Claude.ai Remote OAuth 2.1, OpenCode/Cursor/OpenClaw), `fnox` Secret Vault quick-start, and Live Sync & Dispatch CLI reference |
| `GET /preview/{id}` | Sandboxed `ammonia`-cleaned HTML preview rendered inside `<iframe sandbox="">` |

# Hardening Controls

| Control | Purpose |
|---|---|
| **Loopback Bind Only (`127.0.0.1`)** | Never exposes the console on LAN or public interfaces |
| **Per-Run Random Bearer Token** | Prevents cross-origin / local-process CSRF or silent approval from untrusted browser tabs or agents |
| **Zero-JS Strict HTTP `Content-Security-Policy`** | `default-src 'none'; style-src 'unsafe-inline'; frame-src 'self'` — zero JavaScript, zero external fonts/CDNs, blocks remote scripts and tracking pixels |
| **`<iframe sandbox="">` Email Preview** | Isolates rendered HTML drafts/emails inside a fully sandboxed iframe with zero script or form privileges |
| **Canonical SHA-256 Verification** | Displays recipient lists, `Bcc` flags, secret-risk warnings, and the canonical SHA-256 digest from [Policy](/architecture/policy.md) before approving a row in [Store](/architecture/store.md) |

[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
[^wardbox-cargo]: wardbox dependency manifest (`Cargo.toml`)
