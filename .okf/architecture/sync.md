---
type: Component
title: Standard-Protocol Live Sync, fnox Secrets, Outbound Dispatch & Per-Account Proxy
description: Live IMAP/JMAP/CalDAV sync adapters, pure-Rust SMTP/JMAP outbox dispatch, fnox secret vault references, BYO-GCP OAuth PKCE loopback flow, 30+ global/APAC provider presets, and per-account socks5h proxy routing.
tags:
  - architecture
  - sync
  - dispatch
  - imap
  - jmap
  - caldav
  - smtp
  - fnox
  - proxy
keywords:
  - sync
  - dispatch
  - imap
  - smtp
  - jmap
  - caldav
  - fnox
  - coremail
  - rfc 2971
  - sasl-ir
  - mutf-7
  - socks5h
  - proxy
  - clash
  - oauth2
  - pkce
  - gmail
  - 163
  - qq
  - feishu
  - dingtalk
covers:
  - src/sync.rs
  - src/config.rs
  - src/dispatch.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-04T09:00:00Z'
sources:
  - id: wardbox-config
    resource: src/config.rs
    title: Provider presets, fnox secret resolution, proxy validation, and BYO OAuth guide
  - id: wardbox-dispatch
    resource: src/dispatch.rs
    title: Approved outbox SMTP and JMAP transmission
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository layout and rules
---

# Overview

`src/sync.rs`, `src/config.rs`, and `src/dispatch.rs` implement live standard-protocol mail and calendar synchronization (**IMAP / JMAP / CalDAV** via `wardbox sync`) and approved outbound delivery (**SMTP / JMAP** via `wardbox outbox approve <id> --dispatch`) backed by [Store](/architecture/store.md), keeping `wardbox` completely immune to Google's February 1, 2027 Workspace REST API cutoff.[^wardbox-agents][^wardbox-dispatch]

# Live Sync, BYO OAuth Loopback & Approved Dispatch

- **Live Sync (`wardbox sync`):** Fetches recent messages over TLS IMAP (pure-Rust `tokio-rustls`) or JMAP and events over CalDAV (`PROPFIND`/`REPORT`), routing every inbound payload through [Sanitizer](/architecture/sanitize.md) and [Calendar](/architecture/calendar.md) before persisting into [Store](/architecture/store.md).[^wardbox-agents]
- **BYO Google OAuth2 Loopback (`wardbox auth google`):** Runs a local `127.0.0.1` PKCE S256 loopback authorization flow using the user's personal GCP Desktop OAuth Client ID/Secret (referenced via `fnox:`, `env:`, `keyring:`, or `file:`) and optionally saves the returned refresh token directly into `fnox` (`--save-to-fnox`) or a `chmod 600` file (`--save-to-file`).[^wardbox-config]
- **Outbound Dispatch (`src/dispatch.rs`):** Transmits only `approved` Ring 4 outbox items over pure-Rust `lettre` (`tokio1-rustls-tls`) SMTP or JMAP after re-verifying the canonical SHA-256 payload digest, transitioning the row to `dispatched` and appending to `audit_log`.[^wardbox-dispatch]

# Provider Presets & Wire-Level Quirks

`PROVIDER_PRESETS` in `src/config.rs` encodes global and APAC provider profiles along with deterministic wire-level quirk flags (`ProviderQuirks`):[^wardbox-config]

| Quirk Flag | Providers Affected | Mitigation |
|---|---|---|
| `requires_imap_id` | NetEase 163 / 126 / Coremail | Sends non-empty RFC 2971 `IMAP ID` on every connection to avoid `Unsafe Login` rejections |
| `disable_sasl_ir` | Coremail servers | Disables IMAP `SASL-IR` initial response to prevent `BAD Request not ending with` failures |
| `mutf7_folders` | Legacy IMAP servers (`163`, `qq`, etc.) | Decodes modified UTF-7 (`mUTF-7`) mailbox names accurately |
| `caldav_read_only` | Feishu (Lark) CalDAV | Flags read-only CalDAV calendars explicitly with `caldav_warning` |
| `preserve_caldav_primary_path` | DingTalk CalDAV | Preserves the required `/primary/` CalDAV URL suffix |
| `daily_mb_cap_recommended` | Gmail (`1024 MB`), iCloud (`512 MB`), etc. | Enforces per-account daily sync budgets well below provider lockout thresholds (Gmail ~2.5 GB/day) |

# Secret Vault (`fnox`) & Per-Account Proxy Protection

- Each `[[accounts]]` entry supports an independent `proxy_url` (`socks5h://`, `socks5://`, `http://`), enabling hybrid routing (for example, Gmail over local Clash/mihomo `socks5h://127.0.0.1:7890` while 163/QQ connect directly).[^wardbox-config]
- `should_bypass_proxy()` unconditionally bypasses `127.0.0.1`, `localhost`, `::1`, and `*.localhost` so local OAuth redirect callbacks and Proton Mail Bridge never break under a proxy.[^wardbox-config]
- `AccountConfig::validate()` rejects raw plaintext passwords in `config.toml`; credentials must use `fnox:<KEY>`, `env:`, `keyring:`, or `file:` references (`wardbox auth fnox-init` generates commit-safe `fnox.toml` manifests for Keychain, age, 1Password, or Bitwarden).[^wardbox-config]

For OAuth policy and zero-CASA justification, see [Zero-CASA BYO OAuth](/decisions/zero-casa-byo-oauth.md).

[^wardbox-config]: Provider presets, fnox secret resolution, proxy validation, and BYO OAuth guide (`src/config.rs`)
[^wardbox-dispatch]: Approved outbox SMTP and JMAP transmission (`src/dispatch.rs`)
[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
