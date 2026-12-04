<p align="center">
  <b>English</b> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a>
</p>

<p align="center">
  <img src="docs/assets/logo.svg" width="76" height="76" alt="wardbox logo" />
</p>

<h1 align="center">wardbox</h1>

<p align="center">
  <b>Local-first email &amp; calendar firewall for AI agents, written in Rust.</b><br />
  One static binary stands between your inbox and your agents — sub-millisecond offline search on Turso DB,<br />
  pre-LLM prompt-injection defense, and SHA-256 human sign-off before anything leaves your machine.
</p>

<p align="center">
  <a href="https://github.com/brixtonpham/wardbox/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/brixtonpham/wardbox/ci.yml?branch=main&label=CI&style=flat-square" alt="CI status" /></a>
  <a href="https://github.com/brixtonpham/wardbox/releases"><img src="https://img.shields.io/github/v/release/brixtonpham/wardbox?style=flat-square&color=1877F2" alt="Latest release" /></a>
  <img src="https://img.shields.io/badge/rust-1.88%2B-CE422B?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.88+" />
  <img src="https://img.shields.io/badge/unsafe-0%20(forbid)-2EA043?style=flat-square" alt="Zero unsafe code" />
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-555?style=flat-square" alt="MIT OR Apache-2.0" /></a>
</p>

<p align="center">
  <a href="#try-it-in-15-seconds"><b>Quickstart</b></a> ·
  <a href="#installation">Install</a> ·
  <a href="#connect-your-ai-client">AI Clients</a> ·
  <a href="#how-it-works">Security Rings</a> ·
  <a href="#real-accounts-live-sync--fnox">Live Sync &amp; fnox</a> ·
  <a href="docs/mcp-configs.md">MCP Configs</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/studio-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/studio-outbox-light.png" />
    <img src="docs/assets/studio-outbox-light.png" width="900" alt="wardbox zero-JS localhost approval studio" />
  </picture>
</p>

<p align="center">
  <i>Zero-JS localhost approval studio (<code>127.0.0.1</code>) — catches hidden BCC exfil, leaked API keys, and prompt injections before anything leaves your machine.</i>
</p>

---

## Why `wardbox`

Giving an autonomous coding agent direct access to email and calendar hits three walls fast:

- **No `$5 / 1k` search tax or `551 KB` schema bloat.** Google's Workspace AI Tools Addendum bills Scaled Tier MCP calls (`$5 / 1,000` Gmail searches), dumps `551 KB` of tool definitions into every prompt, and phases out direct Workspace REST access on Feb 1, 2027. `wardbox` syncs locally into pure-Rust **Turso DB** (`0.14–0.46 ms` offline EN / VI / CJK search at `$0 / 1k`) and serves a **`4.01 KB`** full MCP schema (`1.60 KB` read-only — **`137×` smaller**).
- **Prompt rules break under autonomy; Rust doesn't.** Telling an LLM *"ignore hidden text and ask before sending"* disappears after context compaction. `wardbox` strips hidden CSS, invisible Unicode, EchoLeak Markdown image exfil, and poisoned `.ics` invites *before* the model sees a single token.
- **Agents never get a silent "Send" or "Delete" button.** Four hard-enforced capability rings separate reading, reversible organizing (1-click undo), drafting, and outbound dispatch — where every send freezes behind a canonical **SHA-256** digest until you approve it out-of-band.

No Docker. No Node. No Electron. No C SQLite. No OpenSSL.

---

## Try it in 15 seconds

Zero credentials required. `--sample` spins up an isolated in-memory Turso sandbox preloaded with multilingual mail (EN / ZH-CN / ZH-TW / VI), recurring calendar conflicts, and 3 live prompt-injection payloads:

```bash
# 1. Run the offline security, FTS benchmark, and scheduling sandbox
wardbox demo

# 2. Launch the zero-JS localhost approval studio in your browser
wardbox ui --sample

# 3. Or preview/wire MCP configs for every supported AI client
wardbox integrate all --ring read --with-fnox
```

---

## Installation

**mise** *(recommended)*

```bash
mise use -g github:brixtonpham/wardbox
```

**Homebrew**

```bash
brew install brixtonpham/tap/wardbox
```

**Cargo** *(Rust 1.88+ MSRV)*

```bash
cargo install --git https://github.com/brixtonpham/wardbox --locked
```

**Prebuilt binaries** — macOS (Apple Silicon & Intel), Linux (`x86_64`), and Windows (`x86_64`) archives with `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/brixtonpham/wardbox/releases).

---

## Connect your AI client

`wardbox integrate` safely merges **only** the `wardbox` entry into existing JSON or TOML configs without touching sibling MCP servers. Add `--with-fnox` to launch through [`fnox`](https://fnox.jdx.dev/) so secrets never touch disk in plaintext:

```bash
wardbox integrate claude-code    --ring draft --with-fnox --write
wardbox integrate claude-desktop --ring read  --with-fnox --write
wardbox integrate gemini-cli     --ring read  --with-fnox --write
wardbox integrate agy            --ring read  --with-fnox --write
wardbox integrate codex          --ring draft --with-fnox --write
wardbox integrate cursor         --ring read  --with-fnox --write
wardbox integrate opencode       --ring read  --with-fnox --write
wardbox integrate openclaw       --ring read  --with-fnox --write

# Safe autonomous ("YOLO") setup: prints launch command (e.g. `claude --dangerously-skip-permissions`,
# `codex --yolo`, `agy --dangerously-skip-permissions`) with Rust-enforced 4-ring guardrails
wardbox integrate claude-code    --ring draft --with-fnox --yolo-safe --write
```

**ChatGPT & Claude.ai Remote Connectors (built-in OAuth 2.1):**

```bash
# Exposes RFC 9728 / 8414 discovery, RFC 7591 DCR, PKCE S256 consent, and Bearer /mcp
wardbox mcp --ring read --http 127.0.0.1:8787 --public-url https://<your-tunnel>
```

Full copy-paste configs, Cloudflare Tunnel / Tailscale Funnel instructions, and per-account `socks5h://` proxy examples live in [`docs/mcp-configs.md`](docs/mcp-configs.md).

---

## Real accounts, live sync & `fnox`

`config.toml` rejects raw passwords and tokens on load. Every credential uses a reference: `fnox:<KEY>` (or `fnox:<profile>:<KEY>`), `env:<VAR>`, `keyring:<service>/<account>`, or `file:<path>`.

```bash
# 1. Scaffold a commit-safe fnox.toml secret vault (keychain | age | 1password | bitwarden)
wardbox auth fnox-init --provider keychain
fnox set WARDBOX_FASTMAIL_TOKEN

# 2. Or wire Gmail / Google Workspace with BYO GCP OAuth2 loopback ($0/yr, zero CASA fees)
wardbox auth google --setup
wardbox auth google \
  --client-id-ref fnox:WARDBOX_GOOGLE_CLIENT_ID \
  --client-secret-ref fnox:WARDBOX_GOOGLE_CLIENT_SECRET \
  --save-to-fnox WARDBOX_GOOGLE_REFRESH_TOKEN

#    Or wire Outlook / Microsoft 365 Graph with BYO Entra OAuth2 loopback (zero bundled Client ID)
wardbox auth microsoft --setup

# 3. Sync real mail & universal calendars (IMAP TLS / JMAP / CalDAV / M365 Graph / .ics feeds / macOS Apple Calendar)
wardbox sync --folder INBOX --limit 50
#    Or sync macOS Apple Calendar.app standalone (zero config.toml required):
wardbox sync --apple-calendar

# 4. Approve and dispatch an agent-queued reply (pure-Rust SMTP TLS / JMAP)
wardbox outbox list
wardbox outbox approve <id> --digest <sha256> --dispatch
```

Supports **30+ provider presets** and **Universal Calendars** out of the box: Fastmail (JMAP + CalDAV), Stalwart, Gmail & Google Calendar (BYO OAuth2 IMAP/CalDAV), Outlook/M365 (BYO Entra OAuth2 Graph), read-only `.ics` / `webcal://` subscriptions (Proton Calendar, Notion Calendar, Calendly), local macOS Apple Calendar (`--apple-calendar`), Apple iCloud, Proton Mail Bridge (`127.0.0.1`), and 163 / QQ / WeCom / Feishu / DingTalk (`wardbox auth presets` lists all quirks). Optional encrypted Turso Cloud sync is available via `--turso-url` (`WARDBOX_TURSO_URL`) + `--turso-auth-token` + `--turso-encryption-key`.

---

## How it works

### 4-Ring Capability Boundary (enforced outside the LLM)

```mermaid
flowchart LR
    Agent["AI Agent\n(Claude / Gemini / Codex /\nOpenCode / Cursor / ChatGPT)"]
    Firewall["Pre-LLM Firewall\nDOM+CSS + Unicode +\nCJK MIME + Boundary Framing"]
    R1["Ring 1: read (default)\nTurso FTS BM25, sanitized read,\nmulti-calendar free/busy"]
    R2["Ring 2: organize\nReversible tags & archive\n-> undo_journal (0 EXPUNGE)"]
    R3["Ring 3: draft\nEditable drafts & holds\n(ATTENDEE send-gated)"]
    R4["Ring 4: dispatch\nImmutable SHA-256 intent\n-> pending_actions outbox"]
    Human["Out-of-Band Human Approval\nCLI `--dispatch` or 127.0.0.1 Studio\n(Bearer + Zero-JS CSP + iframe sandbox)"]

    Agent -->|"stdio / Streamable HTTP\n+ OAuth 2.1"| R1
    Firewall -->|"<<untrusted>> + alerts"| R1
    R1 --> R2 --> R3 --> R4
    R4 -.->|"Approval never exposed in MCP"| Human
```

| Ring | Flag | Agent capability | Structural invariant |
|---|---|---|---|
| **1. `read`** *(default)* | `--ring read` | Local Turso FTS search, sanitized reads, multi-calendar free/busy | Zero mutating tools exist in `tools/list` |
| **2. `organize`** | `--ring organize` | Reversible tags, folders, and archive | Every edit logs before/after state to `undo_journal`; `EXPUNGE` / permanent delete never exists |
| **3. `draft`** | `--ring draft` | Stage email drafts & tentative holds (`mail_calendar_schedule_assist`) | Rejects external `ATTENDEE` invites so holds cannot silently email guests |
| **4. `dispatch`** | `--ring dispatch` | Queue outbound send / reply / RSVP intents into `pending_actions` | Sealed with canonical SHA-256 digest + unknown-recipient, `Bcc`, and secret-leak warnings; approval happens only out-of-band |

> **Safe autonomous / skip-permissions mode (`--yolo-safe` & `--auto-approve-trusted`):** Running coding agents with `--dangerously-skip-permissions` or `--yolo` stays bounded by wardbox's Rust 4-ring engine outside the LLM (`wardbox integrate <target> --yolo-safe` never silently escalates rings or enables auto-approval). For unattended low-risk notifications, explicit opt-in `--auto-approve-trusted` (on `wardbox mcp` or `wardbox outbox approve`) auto-approves **only** when every `To`/`Cc` recipient matches `trusted_recipients` in `config.toml` (exact email or anchored `@domain.tld`), `Bcc` is empty, calendar attendee mutations are absent, and secret-leak + query-URL scans are clean — still recording SHA-256 digests and `audit_log` provenance (`approved_by = "policy:trusted-allowlist"`).

---

## Comparison

| | **`wardbox`** | Google Workspace MCP | `gws` / `gogcli` | `himalaya` + `calendula` |
|---|---|---|---|---|
| **MCP `tools/list` size** | **`1.60 KB`** read / **`4.01 KB`** full | `551 KB` | No native MCP | Split stdio servers |
| **Local search cost & speed** | **`$0 / 1k`** (`0.14–0.46 ms`, Turso FTS) | `$5 / 1k` (30-day memory cap) | Hit by Feb 1, 2027 REST cutoff | Remote IMAP / local |
| **Prompt-injection firewall** | **Pre-LLM** (DOM/CSS, Unicode, EchoLeak, `.ics`) | None | None | None |
| **HITL outbox & undo** | **SHA-256 outbox + `undo_journal` + 0 `EXPUNGE`** | Partner-gated writes | Coarse scopes | `ATTENDEE` gate only |
| **Safe autonomous (`--yolo-safe`)** | **`--yolo-safe` + opt-in `trusted_recipients`** (0 `EXPUNGE`, fail-closed) | None | Unbounded scopes | Manual scripts |
| **Mail + Calendar unified** | **Single Rust binary** (IMAP/JMAP + Google CalDAV, M365 Graph, `.ics` feeds, macOS Apple Calendar) + `schedule_assist` | Separate servers | Separate APIs | Split binaries |
| **Secret vault & proxies** | **`fnox` + `env`/`keyring`/`file` + per-account `socks5h://`** | Google-only | Google-only | Proxy support |
| **License** | **MIT OR Apache-2.0 (Zero CLA)** | Proprietary SaaS | Apache-2.0 / MIT | Apache-2.0 |

---

<details>
<summary><b>Deep-dive: sanitizer defenses, CJK MIME, RFC 5545 calendar &amp; pure-Rust stack</b></summary>

- **Pre-LLM DOM + Inline-CSS Firewall (`src/sanitize.rs`):** Parses HTML via `scraper` + `ammonia` to strip `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, white-on-white hidden text, HTML comments, remote tracking pixels, and EchoLeak Markdown image exfiltration (`![...](https://...)`).
- **Invisible Unicode & Homoglyph Defense:** Strips Unicode Tags (`U+E0000..=U+E007F`), Variation Selectors Supplement (`U+E0100..=U+E01EF`), zero-width joiners, and bidi overrides; wraps untrusted payloads in `<<untrusted ...>>` frames with CJK fullwidth homoglyph escaping and structured `sanitization_alert` metadata.
- **CJK MIME & APAC Provider Quirks (`src/sync.rs`):** Pre-parse `encoding_rs` layer promotes `gb2312`/`gbk`/`x-gbk` to `GB18030` and decodes `Big5` + RFC 2047 `filename` headers; handles Coremail RFC 2971 `IMAP ID`, `SASL-IR` fallback, `mUTF-7` folder decoding, and Feishu/DingTalk CalDAV quirks.
- **Deterministic RFC 5545 Calendar (`src/calendar.rs`):** CLDR Windows-to-IANA `TZID` normalization and deterministic `RRULE` / `RECURRENCE-ID` / `EXDATE` expansion across multiple calendars.
- **Memory & Transport Safety:** Crate-wide `#![forbid(unsafe_code)]`, pure-Rust Turso embedded database (zero C `libsqlite3-sys`), pure-Rust `rustls` TLS across IMAP (`tokio-rustls`), SMTP (`lettre`), and HTTP (`reqwest`) — zero OpenSSL or `native-tls`.

</details>

<details>
<summary><b>CLI command reference</b></summary>

| Command | Description |
|---|---|
| `wardbox demo` | Run zero-credential security, FTS latency, and scheduling sandbox |
| `wardbox ui [--sample] [--port 7422]` | Open zero-JS localhost Astryx studio (`127.0.0.1` + random bearer token) |
| `wardbox integrate <target> [--with-fnox] [--yolo-safe] [--write]` | Generate or safely merge MCP config (and autonomous launch notes) for 10 AI clients |
| `wardbox mcp [--ring read] [--auto-approve-trusted] [--http 127.0.0.1:8787] [--public-url URL]` | Run compact MCP server (`stdio` or Streamable HTTP + OAuth 2.1) |
| `wardbox auth fnox-init [--provider keychain]` | Scaffold commit-safe `fnox.toml` for account & Turso secrets |
| `wardbox auth google [--setup \| --save-to-fnox KEY]` | BYO Google Cloud OAuth2 PKCE loopback flow (`$0/yr`, zero CASA) |
| `wardbox auth microsoft [--setup \| --save-to-fnox KEY]` | BYO Microsoft Entra OAuth2 PKCE loopback flow for Outlook/M365 (zero bundled Client ID) |
| `wardbox sync [--account ID] [--folder INBOX] [--limit 50] [--apple-calendar]` | Sync IMAP TLS / JMAP / CalDAV / M365 Graph / `.ics` feeds / macOS Apple Calendar into Turso DB |
| `wardbox search <query> [--json]` | Sub-millisecond offline EN / VI / CJK Turso FTS BM25 search |
| `wardbox outbox approve [id] [--digest SHA256] [--auto-approve-trusted] [--dispatch]` | Verify SHA-256 digest (or run trusted-allowlist policy) and optionally transmit via SMTP TLS / JMAP |
| `wardbox undo <tx_id>` | Roll back any Ring 2 tag or archive action |
| `wardbox import <path>` | Import local `.eml`, Maildir, or `.ics` files offline |

</details>

---

## Contributing & Development

```bash
mise run check   # cargo fmt --check, clippy -D warnings, full test suite (46 tests)
mise run guard   # attribution guard, gitleaks secret scan, okf validate .okf --strict
mise run demo    # zero-credential smoke test
```

See [`AGENTS.md`](AGENTS.md) for module layout and PR conventions, and [`.okf/`](.okf/) for architecture notes and ADRs.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Zero CLA.

---

<p align="center">
  Built in Vietnam 🇻🇳 by <a href="https://github.com/brixtonpham">Brixton Pham</a> (<a href="https://x.com/brixtonpham">@brixtonpham</a>)
</p>
