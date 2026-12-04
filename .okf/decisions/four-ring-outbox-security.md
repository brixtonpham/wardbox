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
  - yolo-safe
  - trusted_recipients
  - auto-approve-trusted
covers:
  - src/policy.rs
  - src/sanitize.rs
  - src/mcp.rs
  - src/integrate.rs
  - src/web.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-04T17:15:00Z'
sources:
  - id: wardbox-policy
    resource: src/policy.rs
    title: CapabilityRing and OutboxPayload security enforcement
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox security invariants
---

# Context

Email and calendar ingestion exposes AI agents to indirect prompt injection (hidden CSS, invisible Unicode, EchoLeak Markdown GET exfiltration, and poisoned `.ics` invites). Furthermore, long-running autonomous loops suffer context compaction that can drop prompt-level guardrails such as *"wait for confirmation before deleting or sending"*, and developers increasingly run coding agents with client-side skip-permission flags (`--dangerously-skip-permissions`, `--yolo`). Relying on MCP Elicitation also fails across coding agents that do not implement it.

# Decision

Enforce security deterministically in Rust outside the LLM across [Policy](/architecture/policy.md), [Sanitizer](/architecture/sanitize.md), [MCP Gateway](/architecture/mcp.md), and [HITL Web Console](/architecture/web.md):[^wardbox-policy][^wardbox-agents]

1. **Four Progressive Rings:** `read` (default, zero mutating tools) -> `organize` (reversible mutations backed by `undo_journal`) -> `draft` (editable drafts and attendee-free tentative holds) -> `dispatch` (enqueue immutable intents into `pending_actions`).
2. **Never Expose `EXPUNGE` or Direct Send:** Permanent delete and unapproved send/RSVP tools do not exist anywhere in MCP `tools/list`.
3. **Immutable Canonical SHA-256 Outbox:** Every queued outbound intent is hashed with `OutboxPayload::canonical_sha256()` and scanned for unknown recipients, `Bcc` headers, query-parameter URLs, and high-entropy secrets before out-of-band human approval via CLI or the bearer-protected `127.0.0.1` console.
4. **`ATTENDEE` Send-Gating:** Calendar writes in Ring 3 (`draft`) reject external attendees so calendar operations cannot silently email external guests.
5. **Safe Autonomous Mode (`--yolo-safe`) & Explicit Opt-In Trusted Auto-Approve (`--auto-approve-trusted`):**
   - `wardbox integrate <target> --yolo-safe` generates client configs pinned to `--ring <ring>` alongside ready-to-paste autonomous launch commands and 4-ring boundary reminders, without ever silently escalating rings or injecting `--auto-approve-trusted`.
   - Explicit opt-in `--auto-approve-trusted` (on `wardbox mcp` or `wardbox outbox approve`, off by default) paired with `trusted_recipients` in `config.toml` is the sole narrow policy bypass for manual sign-off. It is enforced fail-closed in Rust (`evaluate_trusted_auto_approve`): hard-blocks empty allowlists, any non-empty `Bcc` (even if trusted), any `SECRET_LEAK_DETECTED` / `QUERY_URL_EXFIL` / `CALENDAR_ATTENDEE_MUTATION` / `UNKNOWN_RECIPIENT` signal, and any malformed, spoofed, or non-allowlisted `To`/`Cc` recipient, while still recording `OutboxPayload::canonical_sha256()`, `pending_actions.approved_by = "policy:trusted-allowlist"`, and `audit_log` provenance.

# Consequences

- Context compaction, client skip-permission flags, or a successful prompt injection cannot wipe an inbox, silently email external recipients, or exfiltrate secrets via `Bcc`.
- Outbound delivery requires an explicit out-of-band human confirmation step unless both `trusted_recipients` and `--auto-approve-trusted` are explicitly configured and every fail-closed check passes; any risk warning or ambiguity falls back to manual approval.

[^wardbox-policy]: CapabilityRing and OutboxPayload security enforcement (`src/policy.rs`)
[^wardbox-agents]: wardbox security invariants (`AGENTS.md`)
