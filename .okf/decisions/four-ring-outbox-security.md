---
type: Decision
title: Four-Ring Capability Boundary & Out-of-Band HITL Outbox
description: Enforce four deterministic capability rings outside the LLM with an immutable SHA-256 HITL approval outbox, undo journal, ATTENDEE send-gating, and zero EXPUNGE tools.
tags:
  - decision
  - security
  - hitl
  - prompt-injection
keywords:
  - four-ring
  - capability ring
  - hitl
  - outbox
  - sha256
  - expunge
  - undo_journal
  - attendee
  - openclaw
  - compaction
  - lethal trifecta
covers:
  - src/policy.rs
  - src/sanitize.rs
  - src/mcp.rs
  - src/web.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-03T08:45:00Z'
sources:
  - id: wardbox-policy
    resource: src/policy.rs
    title: CapabilityRing and OutboxPayload security enforcement
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox security invariants
---

# Context

Email and calendar ingestion exposes AI agents to indirect prompt injection (hidden CSS, invisible Unicode, EchoLeak Markdown GET exfiltration, and poisoned `.ics` invites). Furthermore, long-running autonomous loops suffer context compaction that can drop prompt-level guardrails such as *"wait for confirmation before deleting or sending"*. Relying on MCP Elicitation also fails across coding agents that do not implement it.

# Decision

Enforce security deterministically in Rust outside the LLM across [Policy](/architecture/policy.md), [Sanitizer](/architecture/sanitize.md), [MCP Gateway](/architecture/mcp.md), and [HITL Web Console](/architecture/web.md):[^wardbox-policy][^wardbox-agents]

1. **Four Progressive Rings:** `read` (default, zero mutating tools) -> `organize` (reversible mutations backed by `undo_journal`) -> `draft` (editable drafts and attendee-free tentative holds) -> `dispatch` (enqueue immutable intents into `pending_actions`).
2. **Never Expose `EXPUNGE` or Direct Send:** Permanent delete and unapproved send/RSVP tools do not exist anywhere in MCP `tools/list`.
3. **Immutable Canonical SHA-256 Outbox:** Every queued outbound intent is hashed with `OutboxPayload::canonical_sha256()` and scanned for unknown recipients, `Bcc` headers, and high-entropy secrets before out-of-band human approval via CLI or the bearer-protected `127.0.0.1` console.
4. **`ATTENDEE` Send-Gating:** Calendar writes in Ring 3 (`draft`) reject external attendees so calendar operations cannot silently email external guests.

# Consequences

- Context compaction or a successful prompt injection cannot wipe an inbox, silently email external recipients, or exfiltrate secrets via `Bcc`.
- Outbound delivery always requires an explicit out-of-band human confirmation step.

[^wardbox-policy]: CapabilityRing and OutboxPayload security enforcement (`src/policy.rs`)
[^wardbox-agents]: wardbox security invariants (`AGENTS.md`)
