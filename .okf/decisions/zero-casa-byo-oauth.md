---
type: Decision
title: Zero-CASA BYO Google OAuth & Zero-CASA Protocols First
description: Never bundle a shared Google OAuth Client ID; prioritize standard zero-CASA protocols and ship a BYO-GCP OAuth wizard instructing In Production status to avoid CASA Tier 2 fees and 7-day token expiry.
tags:
  - decision
  - security
  - oauth
  - cost
keywords:
  - casa
  - casa tier 2
  - oauth
  - google
  - invalid_grant
  - 7-day expiry
  - in production
  - byo gcp
  - microsoft entra
  - jmap
  - imap
covers:
  - src/config.rs
  - src/sync.rs
  - docs/mcp-configs.md
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-04T17:15:00Z'
sources:
  - id: wardbox-config
    resource: src/config.rs
    title: BYO Google OAuth setup guide and provider presets
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository rules
---

# Context

Requesting restricted Gmail OAuth scopes (`https://mail.google.com/`, `gmail.readonly`, `gmail.modify`) with a bundled shared OAuth Client ID triggers Google's annual **CASA Tier 2** third-party lab audit (`$499–$4,500+/yr`) and exposes all users to shared rate-limit exhaustion.[^wardbox-config] Conversely, personal BYO Google Cloud OAuth apps left in **Testing** mode silently expire refresh tokens after 7 days with `invalid_grant`.[^wardbox-config]

# Decision

1. **Never ship a bundled shared Google or Microsoft OAuth Client ID** (`$0/mo` permanent infra cost).[^wardbox-agents]
2. Support zero-CASA standard protocols first (Fastmail/Stalwart JMAP + CalDAV, Apple iCloud app-specific passwords, Proton Mail Bridge loopback, read-only `.ics` feeds, local macOS Apple Calendar, and 163/QQ/WeCom/Feishu/DingTalk presets).[^wardbox-config]
3. Ship `wardbox auth google --setup` (`byo_google_oauth_guide()`) and `wardbox auth microsoft --setup` (`byo_microsoft_oauth_guide()`) in `src/config.rs`, guiding users to create personal Desktop / Entra ID public-client OAuth apps with `127.0.0.1` PKCE S256 loopback (and flipping Google Publishing Status to **In Production** to eliminate 7-day `invalid_grant` expiry).[^wardbox-config]
4. Enforce conservative per-account `daily_sync_mb` caps (default `1024 MB` for Gmail, well under Gmail's ~2.5 GB/day IMAP lockout threshold) and bypass `proxy_url` on `127.0.0.1` / `localhost` OAuth callbacks.[^wardbox-config]

# Consequences

- Zero recurring audit fees and zero shared OAuth revocation blast radius.
- Gmail users spend ~3 minutes once configuring their personal GCP project; see [Sync](/architecture/sync.md) and `docs/mcp-configs.md`.

[^wardbox-config]: BYO Google OAuth setup guide and provider presets (`src/config.rs`)
[^wardbox-agents]: wardbox repository rules (`AGENTS.md`)
