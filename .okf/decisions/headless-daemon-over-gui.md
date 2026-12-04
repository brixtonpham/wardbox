---
type: Decision
title: Headless Daemon Over Desktop GUI
description: Build wardbox as a headless Rust daemon, CLI, and MCP gateway with ephemeral localhost HITL preview instead of a Tauri, Electron, or GPUI desktop email client.
tags:
  - decision
  - architecture
  - maintenance
keywords:
  - headless
  - daemon
  - gui
  - tauri
  - gpui
  - egui
  - electron
  - webview
  - html email rendering
covers:
  - src/web.rs
  - src/mcp.rs
  - src/main.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-03T08:41:00Z'
sources:
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository layout and rules
---

# Context

Desktop Rust email clients inherit high ongoing maintenance cost from HTML/CSS email rendering (GPUI, Iced, and egui lack full HTML/CSS layout engines; Tauri v2 introduces three-engine WebView XSS and IPC divergence plus OS notarization overhead). At the same time, coding-agent workflows require headless, multi-agent, scriptable access rather than a GUI window holding an exclusive file lock.

# Decision

Build `wardbox` strictly as a **single-binary headless Rust daemon, Unix CLI (`--json`), and MCP gateway**, delegating human visual inspection and approval of outbound intents to CLI commands and an optional ephemeral `127.0.0.1` web console rendered inside the user's own browser (`<iframe sandbox="">` + strict CSP).[^wardbox-agents]

# Trade-Offs

- **Post-Ship Cost Reduction:** Eliminates desktop WebView, GPU-UI, and cross-OS installer/notarization churn so maintenance stays focused on IMAP/JMAP/CalDAV protocol compatibility, RFC 5545 recurrence fidelity, and prompt-injection defense.
- **Multi-Agent Concurrency:** Avoids desktop-coupled single-client file locks; multiple AI agents connect concurrently over pure-Rust Turso embedded storage and Streamable HTTP.
- **What Is Deferred:** Rich interactive desktop inbox browsing is out of scope for v0.1; humans inspect drafts and queued actions via [HITL Web Console](/architecture/web.md) or CLI.

[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
