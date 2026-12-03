---
type: Component
title: Pre-LLM Prompt-Injection Sanitizer & CJK MIME Decoder
description: Deterministic HTML DOM+CSS firewall, invisible Unicode/homoglyph stripper, EchoLeak Markdown link killer, and encoding_rs-backed CJK MIME pre-parser.
tags:
  - architecture
  - security
  - sanitizer
  - mime
  - cjk
keywords:
  - sanitize
  - prompt injection
  - html5ever
  - scraper
  - ammonia
  - echoleak
  - unicode tags
  - homoglyph
  - gb18030
  - big5
  - encoding_rs
  - mail-parser
covers:
  - src/sanitize.rs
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

`src/sanitize.rs` sits strictly in front of every LLM-facing read path for both email bodies and `.ics` calendar descriptions.[^wardbox-agents] It neutralizes indirect prompt-injection payloads before an agent ever sees untrusted text and fixes real-world CJK MIME corruption before RFC 5322 parsing.

# Defense Layers

| Layer | Threat Mitigated | Implementation |
|---|---|---|
| **DOM + Inline CSS Stripping** | Hidden-CSS Gmail prompt injections (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, zero-contrast white-on-white text, HTML comments, remote tracking pixels) | Real HTML DOM parsing via `scraper` + `ammonia` rather than CSS-blind text extraction[^wardbox-cargo] |
| **EchoLeak Link Killer** | Markdown image GET exfiltration (`![...](https://...)`, CVE-2025-32711 pattern) | Strips or neutralizes external Markdown image beacons before agent ingestion |
| **Invisible Unicode Firewall** | Covert instructions smuggled in Unicode Tags (`U+E0000..=U+E007F`), Variation Selectors (`U+E0100..=U+E01EF`), zero-width characters, and bidi overrides | Strips disallowed code points and records structured `sanitization_alert` flags |
| **Homoglyph-Safe Boundary Framing** | Prompt breakout via forged delimiter tags or CJK fullwidth homoglyphs (`＜` / `《`) | Wraps untrusted content in `<<untrusted ...>>` markers with delimiter escaping |
| **CJK MIME Pre-Parser** | Corrupt GBK/Big5 bank invoices and legacy headers rejected or mangled by stock `mail-parser` | Normalizes charsets via `encoding_rs`, promotes `gb2312`/`gbk`/`x-gbk` to `GB18030`, preserves `Big5`, and handles RFC 2047 `filename` parameters[^wardbox-cargo] |

# Relationship to Other Modules

- Feeds sanitized text and `sanitization_alert` metadata into [Store](/architecture/store.md) and [MCP Gateway](/architecture/mcp.md).
- Works alongside [Policy](/architecture/policy.md) and [Four-Ring Outbox Security](/decisions/four-ring-outbox-security.md) so even a novel prompt injection that survives text sanitization cannot exfiltrate data or trigger unapproved external sends.

[^wardbox-agents]: wardbox repository layout and rules (`AGENTS.md`)
[^wardbox-cargo]: wardbox dependency manifest (`Cargo.toml`)
