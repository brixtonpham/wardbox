---
type: Component
title: 4-Ring Capability Policy & Outbox Risk Engine
description: Hard-coded capability rings, canonical SHA-256 outbox payload digesting, exfiltration risk warnings, calendar ATTENDEE send-gating, and fail-closed trusted_recipients auto-approve policy.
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
  - trusted_recipients
  - auto-approve-trusted
  - fail-closed
covers:
  - src/policy.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-04T17:15:00Z'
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

# Opt-In Trusted Auto-Approve Policy

For explicit opt-in `--auto-approve-trusted` runs, `src/policy.rs` enforces a deterministic fail-closed allowlist policy (`TrustedAutoApproveDecision`, `validate_trusted_recipient_entry`, `recipient_matches_trusted_allowlist`, `evaluate_outbox_risks_with_trusted`, and `evaluate_trusted_auto_approve`):[^wardbox-policy]

- **Strict Allowlist Grammar (`validate_trusted_recipient_entry`):** Accepts only canonical lowercase exact emails (`local@domain.tld`) and anchored exact domains (`@domain.tld`). Rejects wildcards (`*`), bare `@`, whitespace, angle brackets, quotes, list separators (`,`, `;`), and control characters.
- **Anchored Domain Matching:** `@company.com` matches only when the parsed single-mailbox domain equals `company.com` verbatim, blocking suffix spoofing (`evil-company.com`), prefix spoofing (`company.com.evil.io`), subdomains (`sub.company.com`), and header/list injection.
- **Hard Non-Bypassable Blocks (`evaluate_trusted_auto_approve`):** Auto-approval returns `TrustedAutoApproveDecision::Approved { policy: "trusted_allowlist", approved_by: "policy:trusted-allowlist", .. }` **only** when all of the following hold simultaneously:
  1. `trusted_recipients` contains at least one valid entry (`EMPTY_TRUSTED_ALLOWLIST` otherwise).
  2. `payload.bcc` is empty — even if every `Bcc` address is allowlisted (`BCC_EXFIL_RISK`).
  3. `payload.to` is non-empty (`NO_RECIPIENTS`).
  4. Zero warnings exist in `warnings` AND defense-in-depth payload scans find zero secrets (`SECRET_LEAK_DETECTED`), zero query-parameter URLs (`QUERY_URL_EXFIL`), and zero calendar invite/RSVP attendee mutations (`CALENDAR_ATTENDEE_MUTATION`).
  5. Every single `To` and `Cc` recipient parses as a strict single mailbox and matches `trusted_recipients` (`UNTRUSTED_RECIPIENT` otherwise).

[^wardbox-policy]: CapabilityRing, OutboxPayload, and risk evaluation implementation (`src/policy.rs`)
