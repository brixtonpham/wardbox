# wardbox — AI Agent MCP Configurations, BYO Google OAuth & Per-Account Proxy Guide

This guide provides copy-paste configurations for connecting `wardbox` to **Claude Code**, **OpenClaw**, **Codex**, **OpenCode**, and **Cursor**, plus step-by-step instructions for:

1. **Zero-CASA BYO Google Cloud OAuth** (avoiding the 7-day `invalid_grant` trap and $499–$4,500/yr CASA Tier 2 fees)
2. **Per-account `socks5h://` Clash / mihomo / Sing-box proxy routing** for hybrid Gmail + 163/QQ/WeCom/Feishu/DingTalk setups

---

## Quick Capability Ring Reference

Pass `--ring <read|organize|draft|dispatch>` when launching `wardbox mcp`. Default is `read`.

| Ring | Exposed MCP Capabilities | Destructive / Direct Send Allowed? |
|---|---|---|
| `read` *(default)* | Search local FTS5 store, read sanitized threads, check multi-calendar free/busy | **No** (zero write tools in `tools/list`) |
| `organize` | Reversible tag/label/archive operations recorded in `undo_journal` | **No** (`EXPUNGE` / permanent delete never exist) |
| `draft` | Stage editable email drafts & attendee-free tentative calendar holds (`mail_calendar_schedule_assist`) | **No** (calendar writes block external `ATTENDEE` invites) |
| `dispatch` | Enqueue immutable SHA-256 send/RSVP intents into the out-of-band HITL approval outbox | **Out-of-band human approval required** (`wardbox outbox approve <id>` or localhost console) |

> **Tip:** Add `--sample` to any `args` array below to test the zero-credential sandbox (preloaded with EN/ZH/TW mail, recurring calendar conflicts, and 3 live indirect prompt-injection attacks) before connecting real accounts.

---

## 1. Claude Code

Add via the CLI (user-scoped or project-scoped):

```bash
# Zero-credential sandbox test
claude mcp add --transport stdio wardbox -- wardbox mcp --sample --ring draft

# Production (uses ~/.local/share/wardbox/wardbox.db, default read-only ring)
claude mcp add --transport stdio wardbox -- wardbox mcp --ring read
```

Or add directly to `~/.claude.json` or `.mcp.json` at your project root:

```json
{
  "mcpServers": {
    "wardbox": {
      "command": "wardbox",
      "args": ["mcp", "--ring", "draft"]
    }
  }
}
```

### Multi-Agent Concurrent Daemon Mode (Streamable HTTP)

When running multiple Claude Code sessions alongside Codex or OpenCode against the same SQLite WAL database, start the shared daemon once:

```bash
wardbox mcp --http 127.0.0.1:7421 --ring draft
```

Then point Claude Code at the local Streamable HTTP endpoint:

```bash
claude mcp add --transport http wardbox http://127.0.0.1:7421/mcp
```

---

## 2. OpenClaw

Add `wardbox` to your OpenClaw MCP configuration (`~/.openclaw/openclaw.json` or workspace `mcp.json`). Because OpenClaw runs long-lived autonomous loops where context compaction can drop prompt-level instructions, keep `wardbox` in `draft` or `dispatch` ring so **every** outbound email or invite requires out-of-band human approval in `wardbox outbox`:

```json
{
  "mcpServers": {
    "wardbox": {
      "command": "wardbox",
      "args": ["mcp", "--ring", "dispatch"]
    }
  }
}
```

Or connect to the shared Streamable HTTP daemon so multiple OpenClaw workers share one WAL store without lock contention:

```json
{
  "mcpServers": {
    "wardbox": {
      "type": "http",
      "url": "http://127.0.0.1:7421/mcp"
    }
  }
}
```

---

## 3. Codex CLI

Add `wardbox` to `~/.codex/config.toml`:

```toml
[mcp_servers.wardbox]
command = "wardbox"
args = ["mcp", "--ring", "draft"]
```

For zero-credential testing:

```toml
[mcp_servers.wardbox_sample]
command = "wardbox"
args = ["mcp", "--sample", "--ring", "draft"]
```

Or register via CLI:

```bash
codex mcp add wardbox -- wardbox mcp --ring draft
```

---

## 4. OpenCode

Add `wardbox` to `opencode.json` (global `~/.config/opencode/opencode.json` or project root):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "wardbox": {
      "type": "local",
      "command": ["wardbox", "mcp", "--ring", "draft"],
      "enabled": true
    }
  }
}
```

For multi-agent concurrent access via Streamable HTTP:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "wardbox": {
      "type": "remote",
      "url": "http://127.0.0.1:7421/mcp",
      "enabled": true
    }
  }
}
```

---

## 5. Cursor

Add to `~/.cursor/mcp.json` (global) or `.cursor/mcp.json` (workspace):

```json
{
  "mcpServers": {
    "wardbox": {
      "command": "wardbox",
      "args": ["mcp", "--ring", "draft"]
    }
  }
}
```

For Streamable HTTP daemon mode:

```json
{
  "mcpServers": {
    "wardbox": {
      "url": "http://127.0.0.1:7421/mcp"
    }
  }
}
```

---

## 6. BYO Google Cloud OAuth Guide (Fixing the 7-Day `invalid_grant` Trap at $0/yr)

`wardbox` **never** ships a shared hardcoded Google OAuth Client ID. Bundling a shared OAuth app that requests restricted Gmail scopes (`https://mail.google.com/`, `gmail.readonly`, `gmail.modify`) triggers Google's annual **CASA Tier 2** third-party security audit (**$499–$4,500/yr**) and exposes all users to shared quota exhaustion.

Instead, create a free personal Google Cloud OAuth client in 3 minutes (you can print these exact steps from the binary anytime with `wardbox auth google --setup`):

1. **Create a personal Google Cloud project**
   - Open [Google Cloud Console](https://console.cloud.google.com/) and create a project (e.g., `wardbox-personal`).
2. **Enable required APIs**
   - Go to **APIs & Services -> Library** and enable:
     - **Gmail API** (or use IMAP/SMTP `XOAUTH2`)
     - **Google Calendar API** / **CalDAV API**
3. **Configure the OAuth Consent Screen — and flip it to `In Production`**
   - Go to **Google Auth Platform -> Audience** (or **OAuth consent screen**).
   - Select **External** (or **Internal** if you own a Google Workspace org).
   - Add your Gmail address under **Test users** while configuring.
   - **CRITICAL — Prevent the 7-day `invalid_grant` trap:** Click **PUBLISH APP** to switch Publishing Status from **Testing** to **In Production**.
     - *Why:* Any External GCP OAuth app left in **Testing** automatically revokes OAuth refresh tokens after **7 days**, breaking sync with `invalid_grant`.
     - *Do you need to submit for verification or pay CASA?* **No.** When you stay under the unverified personal cap (only authorizing your own account), Google shows a one-time *"Google hasn't verified this app -> Advanced -> Continue"* screen during your initial login — your refresh tokens persist indefinitely and you pay **$0/yr**.
4. **Create a Desktop OAuth Client ID**
   - Go to **APIs & Services -> Credentials -> Create Credentials -> OAuth client ID**.
   - Application type: **Desktop app**.
   - Download the JSON file to `~/.config/wardbox/google-client.json` and restrict permissions:
     ```bash
     chmod 600 ~/.config/wardbox/google-client.json
     ```
5. **Reference the token safely in `~/.config/wardbox/config.toml`**
   - `wardbox` refuses plaintext secrets in `config.toml`; always use a `secret_ref` (`env:...`, `keyring:...`, or `file:...`):
     ```toml
     default_ring = "read"

     [[accounts]]
     id = "gmail-main"
     email = "you@gmail.com"
     provider = "gmail"
     daily_sync_mb = 1024          # Safely under Gmail's ~2.5 GB/day IMAP lockout threshold
     secret_ref = "env:WARDBOX_GMAIL_TOKEN"
     ```

> **Zero-OAuth alternative:** Prefer native zero-CASA standards? Fastmail (JMAP + CalDAV API token), Stalwart (JMAP + CalDAV), Apple iCloud (app-specific password), and Proton Mail Bridge (local `127.0.0.1` loopback) require zero Google Cloud setup.

---

## 7. Per-Account `socks5h://` Proxy Setup (Clash / mihomo / Sing-box)

Hybrid setups — for example **Gmail / Fastmail over a proxy** alongside **163 / QQ / WeCom / Feishu / DingTalk over direct connection** — often break when relying on global `HTTP_PROXY` / `ALL_PROXY` environment variables:

- Domestic providers (163/QQ/Coremail) trigger risk-control lockouts or drop connections when routed through overseas proxy nodes.
- Global `socks5://` leaks DNS queries (`imap.gmail.com`) locally, causing DNS poisoning.
- Global proxies hijack `127.0.0.1` OAuth redirect listeners and local Proton Mail Bridge ports.

`wardbox` solves all three natively with **per-account `proxy_url`**:

- Always use **`socks5h://`** (with the `h`) so hostname DNS resolution happens remotely on the proxy node (Clash / mihomo default mixed port `7890` or `7897`; Sing-box default `2080`/`1080`).
- Leave `proxy_url` omitted on domestic accounts (`163`, `qq`, `wecom`, `feishu`, `dingtalk`) so they connect directly with zero proxy latency.
- `wardbox` **automatically bypasses `proxy_url`** for `127.0.0.1`, `localhost`, `::1`, and `*.localhost` — OAuth loopback callbacks and Proton Mail Bridge never break.

### Example `~/.config/wardbox/config.toml` (Hybrid Gmail + 163 + QQ + Proton Bridge)

```toml
default_ring = "read"

# 1. Gmail routed through local Clash / mihomo SOCKS5H mixed port
[[accounts]]
id = "gmail-work"
email = "you@gmail.com"
provider = "gmail"
proxy_url = "socks5h://127.0.0.1:7890"
daily_sync_mb = 1024
secret_ref = "env:WARDBOX_GMAIL_TOKEN"

# 2. NetEase 163 Mail — direct connection (no proxy_url)
# Automatically applies Coremail RFC 2971 IMAP ID + SASL-IR fallback + mUTF-7 folder decoding
[[accounts]]
id = "netease-163"
email = "you@163.com"
provider = "163"
daily_sync_mb = 512
secret_ref = "env:WARDBOX_163_AUTH_CODE"

# 3. Tencent QQ Mail — direct connection (no proxy_url)
[[accounts]]
id = "qq-personal"
email = "you@qq.com"
provider = "qq"
daily_sync_mb = 512
secret_ref = "env:WARDBOX_QQ_AUTH_CODE"

# 4. Proton Mail Bridge — local loopback (never proxied)
[[accounts]]
id = "proton-local"
email = "you@proton.me"
provider = "proton-bridge"
daily_sync_mb = 2048
secret_ref = "env:WARDBOX_PROTON_BRIDGE_PW"
```

### Proxy URL Formats Supported

| Scheme | Behavior | Recommended For |
|---|---|---|
| `socks5h://127.0.0.1:7890` | SOCKS5 with remote DNS resolution | **Clash / mihomo / Sing-box / v2ray** *(recommended)* |
| `socks5://127.0.0.1:1080` | SOCKS5 with local DNS resolution | Internal corporate SOCKS5 proxies |
| `http://127.0.0.1:7890` | HTTP CONNECT proxy | Clash HTTP port / corporate HTTP proxies |
| `http://user:pass@host:8080` | Authenticated HTTP proxy | Corporate authenticated gateways |
