# wardbox — Universal AI Client MCP Configs, OAuth 2.1, `fnox`, Live Sync & Proxy Guide

This guide covers connecting `wardbox` to **10 AI clients & tooling workflows** — **Claude Code**, **Claude Desktop**, **Gemini CLI**, **Antigravity CLI (`agy`)**, **OpenAI Codex**, **OpenCode**, **Cursor**, **OpenClaw**, **ChatGPT / Claude.ai Remote MCP (OAuth 2.1)**, and **`fnox` Secret Vault** — plus:

1. **One-command config generator & safe merger** (`wardbox integrate <target> [--with-fnox] [--write]`)
2. **ChatGPT & Claude.ai Remote MCP OAuth 2.1** (RFC 9728 / RFC 8414 / RFC 7591 DCR / PKCE S256 over Cloudflare Tunnel or Tailscale Funnel)
3. **`fnox` secret vault integration** (`fnox:<KEY>`, `wardbox auth fnox-init`, `fnox exec -- wardbox ...`)
4. **Live IMAP / JMAP / CalDAV sync, BYO Google OAuth PKCE loopback, and SMTP / JMAP outbox dispatch**
5. **Per-account `socks5h://` Clash / mihomo / Sing-box proxy routing** for hybrid Gmail + 163/QQ/WeCom/Feishu/DingTalk setups

---

## One-Command Setup (`wardbox integrate`)

Instead of hand-editing JSON or TOML, let `wardbox integrate` generate or safely merge **only** the `wardbox` entry while preserving all existing sibling MCP servers:

```bash
# List all 10 supported targets
wardbox integrate all --ring read

# Print config for any target (add --with-fnox to wrap with `fnox exec --`)
wardbox integrate claude-code --ring draft --with-fnox

# Safely merge into the target client's existing JSON or TOML config
wardbox integrate claude-code --ring read --with-fnox --write
wardbox integrate claude-desktop --ring read --with-fnox --write
wardbox integrate gemini-cli --ring read --with-fnox --write
wardbox integrate agy --ring read --with-fnox --write
wardbox integrate codex --ring draft --with-fnox --write
wardbox integrate opencode --ring draft --with-fnox --write
wardbox integrate cursor --ring draft --with-fnox --write
wardbox integrate openclaw --ring dispatch --with-fnox --write

# Interactive setup guides
wardbox integrate chatgpt --ring read
wardbox integrate fnox --ring read
```

Pass `--output <PATH>` alongside `--write` to merge into a custom config path or isolated test file.

---

## Quick Capability Ring Reference

Pass `--ring <read|organize|draft|dispatch>` when launching `wardbox mcp`. Default is `read`.

| Ring | Exposed MCP Capabilities | Destructive / Direct Send Allowed? |
|---|---|---|
| `read` *(default)* | Search local Turso FTS BM25 store, read sanitized threads, check multi-calendar free/busy | **No** (zero write tools in `tools/list`) |
| `organize` | Reversible tag/label/archive operations recorded in `undo_journal` | **No** (`EXPUNGE` / permanent delete never exist) |
| `draft` | Stage editable email drafts & attendee-free tentative calendar holds (`mail_calendar_schedule_assist`) | **No** (calendar writes block external `ATTENDEE` invites) |
| `dispatch` | Enqueue immutable SHA-256 send/RSVP intents into the out-of-band HITL approval outbox | **Out-of-band human approval required** (`wardbox outbox approve <id> --dispatch` or localhost console) |

> **Tip:** Add `--sample` to any `args` array below to test the zero-credential sandbox (preloaded with EN/ZH/TW mail, recurring calendar conflicts, and 3 live indirect prompt-injection attacks) before connecting real accounts.

---

## 1. Claude Code & Claude Desktop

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

## 6. Gemini CLI & Antigravity CLI (`agy`)

Safely merge `wardbox` into `~/.gemini/settings.json` (Gemini CLI) or `~/.gemini/antigravity/mcp_config.json` (Antigravity `agy`):

```bash
# Gemini CLI
wardbox integrate gemini-cli --ring read --with-fnox --write

# Antigravity CLI (agy)
wardbox integrate agy --ring read --with-fnox --write
```

Generated `mcpServers` block (with `--with-fnox`):

```json
{
  "mcpServers": {
    "wardbox": {
      "command": "fnox",
      "args": ["exec", "--", "wardbox", "mcp", "--ring", "read"]
    }
  }
}
```

---

## 7. ChatGPT Web/Desktop & Claude.ai Remote Connectors (OAuth 2.1)

`wardbox` includes a built-in **MCP OAuth 2.1 Authorization Server** on its Streamable HTTP listener so remote AI connectors can authenticate safely without sharing static tokens or exposing JavaScript consent pages:

- **RFC 9728 Protected Resource Metadata:** `GET /.well-known/oauth-protected-resource` (and `401` `WWW-Authenticate: Bearer resource_metadata=...` discovery on `GET`/`POST /mcp`)
- **RFC 8414 Authorization Server Metadata:** `GET /.well-known/oauth-authorization-server`
- **RFC 7591 Dynamic Client Registration (DCR):** `POST /oauth/register` (validates `https://` or loopback `http://127.0.0.1` / `http://localhost` redirect URIs, `token_endpoint_auth_method: "none"`)
- **Zero-JS Strict-CSP Consent & PKCE S256:** `GET/POST /oauth/authorize` verifies the per-run local `unlock_token` printed at startup in constant time and issues a 5-minute one-time authorization code; `POST /oauth/token` verifies `BASE64URL_NOPAD(SHA256(code_verifier)) == code_challenge` and returns an opaque Bearer `access_token`.

```bash
# 1. Start Streamable HTTP MCP with your tunnel's public HTTPS origin
#    (or set env WARDBOX_MCP_PUBLIC_URL=https://<your-tunnel>)
wardbox mcp --ring read --http 127.0.0.1:8787 --public-url https://<your-tunnel>

# 2. Expose 127.0.0.1:8787 via Cloudflare Tunnel or Tailscale Funnel
cloudflared tunnel --url http://127.0.0.1:8787
# OR:
tailscale funnel 8787

# 3. In ChatGPT Web/Desktop Custom Connectors or Claude.ai Remote Connectors:
#    - Connector URL: https://<your-tunnel>/mcp
#    - Auth: OAuth (auto-discovered via /.well-known/oauth-protected-resource)
#    - Consent page: paste the per-run unlock token printed by `wardbox mcp`
```

Print this flow anytime with `wardbox integrate chatgpt --ring read`.

---

## 8. `fnox` Secret Vault, Live Sync & Outbox Dispatch

`wardbox` supports `fnox:<KEY>` secret references alongside `env:`, `keyring:`, and `file:` — keeping every mailbox password, JMAP token, and OAuth client secret encrypted outside `config.toml`:

```bash
# 1. Scaffold a commit-safe fnox.toml (keychain, age, 1password, or bitwarden)
wardbox auth fnox-init --provider keychain

# 2. Store credentials in fnox
fnox set WARDBOX_FASTMAIL_TOKEN
fnox set WARDBOX_GOOGLE_CLIENT_ID
fnox set WARDBOX_GOOGLE_CLIENT_SECRET

# 3. Sync real IMAP / JMAP / CalDAV accounts into the local Turso FTS store
fnox exec -- wardbox sync --folder INBOX --limit 50

# 4. Approve a staged Ring 4 outbox item (SHA-256 verified) and transmit over SMTP / JMAP
fnox exec -- wardbox outbox approve <id> --dispatch
```

Pass `--with-fnox` to any `wardbox integrate <client>` command to wrap the stdio MCP entry in `fnox exec -- wardbox mcp --ring <ring>`.

---

## 9. BYO Google Cloud OAuth Guide & Loopback PKCE Flow (Fixing the 7-Day `invalid_grant` Trap at $0/yr)

`wardbox` **never** ships a shared hardcoded Google OAuth Client ID. Bundling a shared OAuth app that requests restricted Gmail scopes (`https://mail.google.com/`, `gmail.readonly`, `gmail.modify`) triggers Google's annual **CASA Tier 2** third-party security audit (**$499–$4,500/yr**) and exposes all users to shared quota exhaustion.

Instead, create a free personal Google Cloud OAuth client in 3 minutes (print the guide anytime with `wardbox auth google --setup`, then run the built-in loopback PKCE flow):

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
4. **Create a Desktop OAuth Client ID & run loopback PKCE authorization**
   - Go to **APIs & Services -> Credentials -> Create Credentials -> OAuth client ID** (Application type: **Desktop app**).
   - Store your Client ID and Client Secret in `fnox` and run wardbox's built-in `127.0.0.1` loopback PKCE flow:
     ```bash
     wardbox auth google \
       --client-id-ref fnox:WARDBOX_GOOGLE_CLIENT_ID \
       --client-secret-ref fnox:WARDBOX_GOOGLE_CLIENT_SECRET \
       --save-to-fnox WARDBOX_GOOGLE_REFRESH_TOKEN
     ```
5. **Reference the token safely in `~/.config/wardbox/config.toml`**
   - `wardbox` refuses plaintext secrets in `config.toml`; always use a `secret_ref` (`fnox:...`, `env:...`, `keyring:...`, or `file:...`):
     ```toml
     default_ring = "read"

     [[accounts]]
     id = "gmail-main"
     email = "you@gmail.com"
     provider = "gmail"
     daily_sync_mb = 1024          # Safely under Gmail's ~2.5 GB/day IMAP lockout threshold
     secret_ref = "fnox:WARDBOX_GOOGLE_REFRESH_TOKEN"
     ```

> **Zero-OAuth alternative:** Prefer native zero-CASA standards? Fastmail (JMAP + CalDAV API token), Stalwart (JMAP + CalDAV), Apple iCloud (app-specific password), and Proton Mail Bridge (local `127.0.0.1` loopback) require zero Google Cloud setup.

---

## 10. Per-Account `socks5h://` Proxy Setup (Clash / mihomo / Sing-box)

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
