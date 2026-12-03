---
type: Component
title: Ephemeral Localhost HITL Approval Console
description: Ephemeral 127.0.0.1 Axum web console for out-of-band human inspection and approval of queued outbox intents, hardened with per-run bearer token, strict CSP, and sandboxed iframe preview.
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
  - bearer token
  - csp
  - iframe sandbox
  - html preview
covers:
  - src/web.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-03T08:42:00Z'
sources:
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository layout and rules
  - id: wardbox-cargo
    resource: Cargo.toml
    title: wardbox dependency manifest
---

# Overview

`src/web.rs` provides an optional, ephemeral localhost (`127.0.0.1`) HTTP console built on `axum` so humans can visually inspect `ammonia`-sanitized email previews and approve or reject queued Ring 4 (`dispatch`) intents out-of-band in their own browser — without maintaining a Tauri or GPUI desktop GUI.[^wardbox-agents][^wardbox-cargo]

For why wardbox avoids shipping a desktop GUI client, see [Headless Daemon Over Desktop GUI](/decisions/headless-daemon-over-gui.md).

# Hardening Controls

| Control | Purpose |
|---|---|
| **Loopback Bind Only (`127.0.0.1`)** | Never exposes the approval console on LAN or public interfaces |
| **Per-Run Random Bearer Token** | Prevents cross-origin / local-process CSRF or silent approval from untrusted browser tabs or agents |
| **Strict HTTP `Content-Security-Policy`** | Blocks remote scripts, external images/tracking pixels, and inline script execution |
| **`<iframe sandbox="">` Email Preview** | Isolates rendered HTML drafts/emails inside a fully sandboxed iframe with zero script or form privileges |
| **Canonical SHA-256 Verification** | Displays recipient lists, `Bcc` flags, secret-risk warnings, and the canonical SHA-256 digest from [Policy](/architecture/policy.md) before approving a row in [Store](/architecture/store.md) |

[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
[^wardbox-cargo]: wardbox dependency manifest (`Cargo.toml`)
