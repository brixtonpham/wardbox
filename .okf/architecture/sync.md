---
type: Component
title: Standard-Protocol Sync, APAC Quirks & Per-Account Proxy
description: IMAP/SMTP/JMAP/CalDAV sync adapters, 30+ global and APAC provider presets, Coremail/QQ/Feishu/DingTalk quirk handling, per-account socks5h proxy routing, and BYO-GCP OAuth setup.
tags:
  - architecture
  - sync
  - imap
  - jmap
  - caldav
  - proxy
keywords:
  - sync
  - imap
  - smtp
  - jmap
  - caldav
  - coremail
  - rfc 2971
  - sasl-ir
  - mutf-7
  - socks5h
  - proxy
  - clash
  - oauth2
  - gmail
  - 163
  - qq
  - feishu
  - dingtalk
covers:
  - src/sync.rs
  - src/config.rs
status: stable
generated:
  by: human:brixtonpham
  at: '2026-12-03T08:42:00Z'
sources:
  - id: wardbox-config
    resource: src/config.rs
    title: Provider presets, proxy validation, and BYO OAuth guide
  - id: wardbox-agents
    resource: AGENTS.md
    title: wardbox repository layout and rules
---

# Overview

`src/sync.rs` and `src/config.rs` implement standard-protocol mail and calendar synchronization (**IMAP / SMTP / JMAP / CalDAV**) into [Store](/architecture/store.md), keeping `wardbox` completely immune to Google's February 1, 2027 Workspace REST API cutoff.[^wardbox-agents]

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

# Per-Account Proxy & Loopback Protection

- Each `[[accounts]]` entry supports an independent `proxy_url` (`socks5h://`, `socks5://`, `http://`), enabling hybrid routing (for example, Gmail over local Clash/mihomo `socks5h://127.0.0.1:7890` while 163/QQ connect directly).[^wardbox-config]
- `should_bypass_proxy()` unconditionally bypasses `127.0.0.1`, `localhost`, `::1`, and `*.localhost` so local OAuth redirect callbacks and Proton Mail Bridge never break under a proxy.[^wardbox-config]
- `AccountConfig::validate()` rejects raw plaintext passwords in `config.toml`; credentials must use `env:`, `keyring:`, or `file:` references.[^wardbox-config]

For OAuth policy and zero-CASA justification, see [Zero-CASA BYO OAuth](/decisions/zero-casa-byo-oauth.md).

[^wardbox-config]: Provider presets, proxy validation, and BYO OAuth guide (`src/config.rs`)
[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
