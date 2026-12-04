---
type: Component
title: 4-Ring Capability Policy & Outbox Risk Engine
description: Hard-coded capability rings, canonical SHA-256 outbox payload digesting, exfiltration risk warnings, and calendar ATTENDEE send-gating.
tags:
  - architecture
  - security
  - policy
  - hitl
keywords:
  - policy
  - capability ring
  - read
  - organize
  - draft
  - dispatch
  - sha256
  - outbox
  - attendee
  - risk warning
  - bcc
  - secret detection
covers:
  - src/policy.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-03T08:42:00Z'
sources:
  - id: wardbox-policy
    resource: src/policy.rs
    title: CapabilityRing, OutboxPayload, and risk evaluation implementation
---

# Overview

`src/policy.rs` enforces wardbox's deterministic security boundary completely outside the LLM.[^wardbox-policy] Every MCP tool call is checked against the active `CapabilityRing`, and every outbound intent is canonically hashed and scanned for exfiltration signals before entering `pending_actions` in [Store](/architecture/store.md).

See [Four-Ring Outbox Security](/decisions/four-ring-outbox-security.md) for the security rationale.

# Capability Rings

| Ring | Enum Variant | Ordering | Allowed Operations |
|---|---|---|---|
| `read` | `CapabilityRing::Read` | 0 *(default)* | Local Turso FTS BM25 search, sanitized thread reads, multi-calendar free/busy |
| `organize` | `CapabilityRing::Organize` | 1 | Reversible tags, folder moves, and archive with `undo_journal` snapshots (never `EXPUNGE`) |
| `draft` | `CapabilityRing::Draft` | 2 | Editable email drafts and attendee-free tentative calendar holds |
| `dispatch` | `CapabilityRing::Dispatch` | 3 | Enqueue immutable outbound intents (`send_email`, `reply_email`, `calendar_invite`, `calendar_rsvp`) into `pending_actions` |

# Canonical Digest & Risk Detection

- **`OutboxPayload::canonical_sha256()`:** Length-prefixed SHA-256 digest over `kind`, `account`, `from`, `to`, `cc`, `bcc`, `subject`, `body`, `attachment_hashes`, and `calendar_attendees` so an approved payload cannot be silently mutated between review and delivery.[^wardbox-policy]
- **Risk Evaluation (`evaluate_outbox_risks`):** Flags unknown/external recipients, hidden `Bcc` recipients (defending against `postmark-mcp`-style silent BCC exfiltration), and high-entropy secrets/tokens inside outbound bodies with `RiskSeverity` (`medium`, `high`, `critical`).[^wardbox-policy]
- **`ATTENDEE` Send-Gating:** Any calendar mutation with external attendees is blocked from Ring 3 (`draft`) and forced into Ring 4 (`dispatch`) out-of-band human review.

[^wardbox-policy]: CapabilityRing, OutboxPayload, and risk evaluation implementation (`src/policy.rs`)
