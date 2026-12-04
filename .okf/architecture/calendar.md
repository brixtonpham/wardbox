---
type: Component
title: Deterministic RFC 5545 Calendar & Free/Busy Engine
description: iCalendar, Microsoft Graph JSON, and Apple Calendar JXA parsers, CLDR Windows-to-IANA timezone normalizer, deterministic RRULE/RECURRENCE-ID/EXDATE recurrence expander, and multi-calendar free/busy calculator.
tags:
  - architecture
  - calendar
  - icalendar
  - rrule
keywords:
  - calendar
  - ics
  - rfc 5545
  - tzid
  - cldr
  - windows timezone
  - rrule
  - recurrence-id
  - exdate
  - free busy
  - schedule assist
  - microsoft graph
  - apple calendar
  - jxa
covers:
  - src/calendar.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-04T16:45:00Z'
sources:
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository layout and rules
  - id: wardbox-cargo
    resource: Cargo.toml
    title: wardbox dependency manifest
---

# Overview

`src/calendar.rs` provides deterministic local calendar parsing, recurrence expansion, and multi-calendar free/busy computation using `chrono` and `chrono-tz`.[^wardbox-cargo] All calendar text fields pass through [Sanitizer](/architecture/sanitize.md) before reaching an LLM to block `.ics`-borne calendar promptware.[^wardbox-agents]

# Core Capabilities

1. **RFC 5545 Parsing:** Extracts `VEVENT` components, line unfoldings, `DTSTART`/`DTEND`/`DURATION`, `STATUS`, `TRANSP`, and `ATTENDEE` lists.
2. **Microsoft Graph & Apple Calendar JSON Parsing:** `parse_microsoft_graph_events` converts `/me/calendarView` JSON pages (normalizing Windows timezones, sanitizing HTML bodies via `sanitize_html`, flagging external unaccepted invites, and assigning per-occurrence `recurrence_id` values so expanded occurrences sharing one `iCalUId` never collide on `(calendar_id, uid, recurrence_id)`). `parse_apple_calendar_json` converts JXA Calendar.app JSON arrays cross-platform on Linux, macOS, and Windows with full untrusted text sanitization.
3. **CLDR Windows-to-IANA `TZID` Normalization:** Maps Microsoft Exchange / Outlook Windows timezone names (for example, `Pacific Standard Time`, `China Standard Time`, `Taipei Standard Time`, `Tokyo Standard Time`) to canonical IANA zones (`chrono-tz`) so Outlook invites and Graph events compute accurate UTC offsets across DST transitions.
4. **Deterministic Recurrence Expansion:** Expands `RRULE` schedules (`DAILY`, `WEEKLY`, `MONTHLY`, `YEARLY`, `BYDAY`, `INTERVAL`, `COUNT`, `UNTIL`), subtracts `EXDATE` exclusions (including date-only `EXDATE` values), and applies `RECURRENCE-ID` single-instance overrides.
5. **Multi-Calendar Free/Busy & Cross-Domain Scheduling:** Merges busy intervals across configured accounts in [Store](/architecture/store.md) to power `mail_calendar_schedule_assist` in [MCP Gateway](/architecture/mcp.md).

# Security Boundary

Calendar writes in Ring 3 (`draft`) enforce `ATTENDEE` send-gating via [Policy](/architecture/policy.md): tentative holds must remain attendee-free so a calendar write can never silently email external invitees. Invites or RSVPs carrying external attendees are routed to Ring 4 (`dispatch`) HITL outbox approval.

[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
[^wardbox-cargo]: wardbox dependency manifest (`Cargo.toml`)
