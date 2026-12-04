English | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md)

# wardbox

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](#installation)
[![Unsafe Code: Forbidden](https://img.shields.io/badge/unsafe-0%20%28forbid%29-brightgreen.svg)](#security-architecture)

**Pure-Rust local-first Mail & Calendar daemon, Unix CLI (`--json`), and prompt-injection-safe MCP gateway for Claude Code, Claude Desktop, Gemini CLI, Antigravity (`agy`), Codex, OpenCode, Cursor, OpenClaw, and ChatGPT/Claude.ai Remote Connectors — powered by embedded Turso (`turso` pure-Rust SQL + native Tantivy BM25 FTS + optional encrypted Turso Cloud sync), built-in MCP OAuth 2.1, `fnox` secret vault support, live IMAP/JMAP/CalDAV sync & SMTP/JMAP dispatch, `4.01 KB` full tool schema (`1.60 KB` read-only, `137.4×` smaller than Google's `551 KB`), `$0 / 1k` sub-millisecond local CJK/VI/EN search (vs. `$5 / 1k`), immune to the Feb 1, 2027 Workspace REST cutoff, and enforced by a deterministic 4-ring HITL approval outbox.**

---

## One-Command AI Client Setup (`wardbox integrate`)

Connect any MCP client in one command (safely merges ONLY the `wardbox` entry without clobbering sibling MCP servers; add `--with-fnox` to wrap with `fnox exec --`):

```bash
# Preview all 10 supported targets (claude-code, claude-desktop, gemini-cli, agy, codex, opencode, cursor, openclaw, chatgpt, fnox)
wardbox integrate all --ring read

# Safe-merge directly into your client config
wardbox integrate claude-code --ring draft --with-fnox --write
wardbox integrate gemini-cli  --ring read  --with-fnox --write
wardbox integrate codex       --ring draft --with-fnox --write

# Or start Remote MCP with built-in OAuth 2.1 (RFC 9728 / 8414 / 7591 DCR / PKCE S256) for ChatGPT & Claude.ai
wardbox mcp --ring read --http 127.0.0.1:8787 --public-url https://<your-tunnel>
```

Or drop a 5-line stdio snippet into `.mcp.json` (defaults to safe `read` ring; pass `--sample` for a zero-credential sandbox):

```json
{
  "mcpServers": {
    "wardbox": {
      "command": "wardbox",
      "args": ["mcp", "--sample", "--ring", "draft"]
    }
  }
}
```

> Copy-paste configs for all 10 targets, ChatGPT/Claude.ai Remote OAuth 2.1 over Cloudflare Tunnel / Tailscale Funnel, `fnox` vault setup, BYO Google Cloud OAuth loopback, and per-account `socks5h://` Clash/mihomo proxy routing live in [`docs/mcp-configs.md`](docs/mcp-configs.md).

---

## 15-Second Zero-Credential Quickstart

Test the prompt-injection firewall, CJK + Vietnamese + English local Turso FTS BM25 search, recurring calendar conflict resolver, and SHA-256 HITL approval outbox **without connecting any real email credentials**:

```bash
# 1. Run the live security & cross-domain scheduling sandbox
#    Preloaded with EN/ZH/TW mail, recurring invites, and 3 indirect prompt-injection payloads
wardbox demo

# 2. Query the local CJK-aware Turso FTS BM25 index ($0/1k searches)
wardbox search --sample "invoice"

# 3. Inspect queued outbound actions (canonical SHA-256 digest + risk flags)
wardbox outbox list --sample

# 4. Or launch the compact MCP server directly in zero-credential sandbox mode
wardbox mcp --sample --ring draft
```

> Want to record a terminal demo GIF from your build? Run `vhs demo.tape` (requires [VHS](https://github.com/charmbracelet/vhs)).

---

## Why `wardbox` Exists

Giving an autonomous coding agent raw access to email and calendar hits two structural walls at once:

1. **Cloud Vendor Lock-In & Billing Shocks:** Google's November 2026 Workspace AI Tools Addendum pushes agents off Workspace REST APIs by **February 1, 2027**, bills Scaled Tier MCP calls from request #1 (`$5.00 / 1,000` Gmail searches with zero free MCP quota), injects **`551 KB`** of `tools/list` JSON into context, restricts derived memory retention to 30 days, and partner-gates write tools.
2. **Prompt-Level Safety Fails Under Autonomy:** Real-world context-compaction wipes, hidden-CSS Gmail attacks, EchoLeak Markdown image exfiltration (`![...](https://...)`), and poisoned `.ics` calendar invites prove that telling an LLM *"ask before sending"* is not a security boundary.

`wardbox` replaces cloud proxies and prompt-level wishes with a single local-first Rust binary (`#![forbid(unsafe_code)]`) speaking standard protocols (**IMAP / SMTP / JMAP / CalDAV**) over a pure-Rust embedded **Turso** store (`turso` + native Tantivy BM25 FTS + optional encrypted Turso Cloud sync via `--turso-url`).

---

## Comparison

| Capability | **`wardbox`** | Google Hosted Workspace MCP | `gws` / `gogcli` | `himalaya` + `calendula` | `UCSLabs/mailcraft` |
|---|---|---|---|---|---|
| **MCP `tools/list` Schema** | **`<15 KB`** *(arch spec)* | `551 KB` | Removed in `gws` v0.8 / no native MCP in `gogcli` | Stdio MCP (split binaries) | Desktop-coupled |
| **Search Cost & Recall** | **`$0 / 1k`** *(local Turso FTS BM25, unlimited local recall)* | `$5.00 / 1k` searches *(30-day memory limit)* | Hit by Feb 1, 2027 REST cutoff | Local / remote IMAP | Local |
| **Feb 1, 2027 REST Cutoff** | **Immune** *(IMAP / SMTP / JMAP / CalDAV)* | Mandatory migration | Directly disrupted | Immune | Immune |
| **Mail + Calendar Unified** | **Yes** *(single binary + cross-domain `mail_calendar_schedule_assist`)* | Separate servers | Separate APIs | Split binaries (`himalaya` vs `calendula`) | Yes |
| **Multi-Agent Concurrency** | **Yes** *(async pure-Rust Turso + Streamable HTTP daemon)* | Cloud | CLI per call | Per-process | Exclusive single-client lock in headless CLI |
| **4-Ring HITL Outbox & Sanitizer** | **Yes** *(DOM+CSS + Unicode firewall, SHA-256 outbox, undo journal, `ATTENDEE` gate, 0 `EXPUNGE`)* | Partner-gated writes; no sanitizer | Coarse write scopes | `calendula` gates `ATTENDEE`; no HITL outbox/sanitizer | Framing & hidden-text split; no standalone daemon |
| **Per-Account Proxy & APAC Presets** | **Yes** *(per-account `socks5h://` + 30+ presets incl. 163/QQ/WeCom/Feishu/DingTalk)* | Google-only | Google-only | Proxy support; Coremail quirks | No 163/QQ presets or proxy guide |
| **License & CLA** | **MIT OR Apache-2.0 (Zero CLA)** | Proprietary SaaS | Apache-2.0 / MIT | Apache-2.0 | MIT/Apache-2.0 + **Commercial CLA v1.1** |

---

## Security Architecture

### 4-Ring Capability Boundary (Enforced Outside the LLM)

```mermaid
flowchart LR
    Agent["AI Agent\n(Claude Code / OpenClaw /\nCodex / OpenCode / Cursor)"]
    Sanitizer["Pre-LLM Sanitizer\nDOM+CSS + Unicode +\nCJK MIME + Boundary Framing"]
    R1["Ring 1: read (default)\nTurso FTS BM25 search, sanitized read,\nmulti-cal free/busy"]
    R2["Ring 2: organize\nReversible tags/archive\n-> Turso undo_journal\n(NO EXPUNGE ever)"]
    R3["Ring 3: draft\nEditable drafts &\nattendee-free holds\n(ATTENDEE gated)"]
    R4["Ring 4: dispatch\nImmutable SHA-256 intent\n-> pending_actions outbox"]
    Human["Out-of-Band Human Approval\nCLI `wardbox outbox approve <id>`\nor Ephemeral 127.0.0.1 Console\n(Bearer Token + CSP + iframe sandbox)"]

    Agent -->|"JSON-RPC 2.0\nstdio / Streamable HTTP"| R1
    Sanitizer -->|"<<untrusted>> + alerts"| R1
    R1 --> R2 --> R3 --> R4
    R4 -.->|"Blocked inside MCP"| Human
```

| Ring | Flag | What the Agent Can Do | Hard Structural Guarantees |
|---|---|---|---|
| **1. `read`** *(default)* | `--ring read` | Local Turso FTS BM25 search, read sanitized threads, check multi-calendar free/busy | Zero mutating tools exist in `tools/list` |
| **2. `organize`** | `--ring organize` | Reversible labels, folders, and archive | Every mutation writes a rollback entry to `undo_journal`; `EXPUNGE` / permanent delete is never exposed |
| **3. `draft`** | `--ring draft` | Stage email drafts & tentative calendar holds (`mail_calendar_schedule_assist`) | Calendar writes block external `ATTENDEE` dispatch so holds cannot silently email guests |
| **4. `dispatch`** | `--ring dispatch` | Enqueue outbound send/reply/invite/RSVP intents into `pending_actions` | Stamped with canonical SHA-256 digest (`From`/`To`/`Cc`/`Bcc`/body/attachment hashes) + unknown-recipient, `Bcc`, and high-entropy secret risk warnings; **approval is never an MCP tool** |

### Pre-LLM Sanitizer & Protocol Hardening

- **DOM + Inline-CSS Firewall:** Parses HTML via `scraper` + `ammonia` to strip `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, white-on-white hidden text, HTML comments, remote tracking pixels, and EchoLeak Markdown image links (`![...](https://...)`).
- **Invisible Unicode & Homoglyph Defense:** Strips Unicode Tags (`U+E0000..=U+E007F`), Variation Selectors (`U+E0100..=U+E01EF`), zero-width characters, and bidi overrides; wraps untrusted payloads in `<<untrusted ...>>` boundaries with CJK fullwidth homoglyph escaping and emits structured `sanitization_alert` flags.
- **CJK MIME & APAC Provider Compatibility:** Pre-parse `encoding_rs` layer promotes `gb2312`/`gbk`/`x-gbk` to `GB18030` and handles `Big5` + RFC 2047 `filename` headers; provider profiles bake in Coremail RFC 2971 `IMAP ID`, `SASL-IR` fallback, `mUTF-7` folder decoding, and Feishu/DingTalk CalDAV quirks.
- **Deterministic Calendar Engine:** Parses RFC 5545 `.ics` payloads with CLDR Windows-to-IANA `TZID` normalization and deterministic `RRULE` / `RECURRENCE-ID` / `EXDATE` expansion.
- **Zero Plaintext Secrets (`fnox` Ready):** `config.toml` rejects raw passwords/tokens on load — credentials must be referenced via `fnox:<KEY>`, `env:`, `keyring:`, or `file:` (`secrecy` + `zeroize`), scaffoldable via `wardbox auth fnox-init`, and `wardbox` never bundles a shared Google OAuth Client ID (zero CASA Tier 2 cost).
- **Memory Safety:** `#![forbid(unsafe_code)]` crate-wide with pure-Rust TLS (`rustls`, zero OpenSSL/`native-tls`).

---

## Installation

### Prebuilt Binaries (GitHub Releases)

Download prebuilt archives with verified `SHA256SUMS.txt` from [GitHub Releases](https://github.com/brixtonpham/wardbox/releases) for:
- macOS Apple Silicon (`aarch64-apple-darwin`)
- macOS Intel (`x86_64-apple-darwin`)
- Linux x86_64 (`x86_64-unknown-linux-gnu`)
- Windows x86_64 (`x86_64-pc-windows-msvc`)

### Cargo (Rust 1.88+ MSRV)

```bash
cargo install --git https://github.com/brixtonpham/wardbox --locked
```

### Homebrew

```bash
brew install brixtonpham/tap/wardbox
```

### mise

```bash
mise use -g github:brixtonpham/wardbox
```

---

## Connecting Real Accounts, Live Sync & Dispatch

1. **Zero-plaintext secret vault with `fnox`:**
   ```bash
   wardbox auth fnox-init --provider keychain
   fnox set WARDBOX_FASTMAIL_TOKEN
   ```
   Reference secrets in `~/.config/wardbox/config.toml` via `fnox:<KEY>` (or `env:`, `keyring:`, `file:`).
2. **Zero-CASA standard providers (fastest):** Fastmail (JMAP + CalDAV), Stalwart (JMAP + CalDAV), Apple iCloud (app-specific password), Proton Mail Bridge (`127.0.0.1` loopback), or 163 / QQ / WeCom / Feishu / DingTalk.
3. **Gmail / Google Workspace (BYO GCP OAuth loopback at `$0/yr`):**
   ```bash
   wardbox auth google --setup
   wardbox auth google \
     --client-id-ref fnox:WARDBOX_GOOGLE_CLIENT_ID \
     --client-secret-ref fnox:WARDBOX_GOOGLE_CLIENT_SECRET \
     --save-to-fnox WARDBOX_GOOGLE_REFRESH_TOKEN
   ```
   Flip the OAuth Consent Screen to **In Production** to eliminate the 7-day `invalid_grant` expiry trap without paying CASA Tier 2 fees.
4. **Live IMAP / JMAP / CalDAV sync & SMTP / JMAP outbox dispatch:**
   ```bash
   fnox exec -- wardbox sync --folder INBOX --limit 50
   fnox exec -- wardbox outbox approve <id> --dispatch
   ```
5. **Hybrid proxy routing:** Set `proxy_url = "socks5h://127.0.0.1:7890"` only on the accounts that need it in `~/.config/wardbox/config.toml`; `127.0.0.1` / `localhost` OAuth callbacks and Proton Bridge always bypass the proxy automatically. See [`docs/mcp-configs.md`](docs/mcp-configs.md) for complete examples.

---

## License

Dual-licensed under either of:

- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT))
- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE))

at your option. **Zero CLA** — contributions are accepted directly under the same dual MIT / Apache-2.0 terms.
