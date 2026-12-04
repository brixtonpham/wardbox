[English](README.md) | 简体中文 | [繁體中文](README.zh-TW.md)

# wardbox

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#开源协议)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](#安装)
[![Unsafe Code: Forbidden](https://img.shields.io/badge/unsafe-0%20%28forbid%29-brightgreen.svg)](#安全架构)

**专为 Claude Code、Claude Desktop、Gemini CLI、Antigravity（`agy`）、Codex、OpenCode、Cursor、OpenClaw 与 ChatGPT / Claude.ai 远程连接器打造的本地优先 Rust 邮件 + 日历守护进程、Unix CLI（`--json`）与防提示词注入 MCP 网关：内置标准 MCP OAuth 2.1 授权服务、`fnox` 密钥保险库集成、真实 IMAP/JMAP/CalDAV 同步与 SMTP/JMAP 外发、`<15 KB` 精简工具 Schema（对比 Google 官方 `551 KB`）、纯 Rust Turso 嵌入式数据库 + 原生 Tantivy BM25 全文检索 `$0 / 千次`（对比 `$5 / 千次`）、不受 2027-02-01 Google REST API 断供影响，并内置确定性 4 环人工审批发件箱与单账号独立代理。**

---

## 一键接入所有 AI 客户端（`wardbox integrate`）

无需手改配置，`wardbox integrate` 支持全部 10 个目标（`claude-code`、`claude-desktop`、`gemini-cli`、`agy`、`codex`、`opencode`、`cursor`、`openclaw`、`chatgpt`、`fnox`），安全合并 `wardbox` 节点且不覆盖其他 MCP 服务；加 `--with-fnox` 可自动用 `fnox exec --` 包装密钥：

```bash
# 查看全部 10 个客户端与工具接入摘要
wardbox integrate all --ring read

# 一键安全写入现有 JSON / TOML 配置（自动保留其他 MCP Server）
wardbox integrate claude-code --ring draft --with-fnox --write
wardbox integrate gemini-cli  --ring read  --with-fnox --write
wardbox integrate codex       --ring draft --with-fnox --write

# 启动内置 OAuth 2.1（RFC 9728 / 8414 / 7591 DCR / PKCE S256）供 ChatGPT / Claude.ai 远程接入
wardbox mcp --ring read --http 127.0.0.1:8787 --public-url https://<your-tunnel>
```

也可直接粘贴 5 行 stdio 配置（默认只读 `read` 环；加上 `--sample` 可在**零真实邮箱凭证**下体验沙盒）：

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

> 全部 10 个客户端配置、ChatGPT / Claude.ai 远程 OAuth 2.1（Cloudflare Tunnel / Tailscale Funnel）、`fnox` 密钥保险库、BYO Google Cloud OAuth 本地回环授权与 **Gmail + 163/QQ 混合单账号代理配置**，请查看 [`docs/mcp-configs.md`](docs/mcp-configs.md)。

---

## 15 秒零凭证本地沙盒体验

无需配置任何真实邮箱密码或 OAuth Token，直接验证 3 个真实间接提示词注入拦截、中英文 Turso FTS BM25 检索、跨日历冲突排期与 SHA-256 审批发件箱：

```bash
# 1. 运行内置安全与跨日历排期沙盒（预置中/英/繁邮件、周期日历与 3 个真实注入样本）
wardbox demo

# 2. 本地 CJK + 英文 Turso FTS BM25 全文搜索（零网络请求、$0/千次）
wardbox search --sample "invoice"

# 3. 查看带外人工审批发件箱（规范化 SHA-256 摘要 + 风险告警）
wardbox outbox list --sample

# 4. 直接以沙盒模式启动精简 MCP 服务
wardbox mcp --sample --ring draft
```

---

## 为什么国内与跨境开发者需要 `wardbox`

1. **彻底免疫 2027-02-01 Google Workspace REST API 断供与高价计费**
   - Google 于 2026 年 11 月推出 Workspace AI Tools Addendum，要求 AI Agent 在 **2027 年 2 月 1 日**前退出 Workspace REST API，并转向托管 MCP 收费（Gmail 搜索 **`$5.00 / 1,000 次`**、零免费额度、单次 `tools/list` 塞入 **`551 KB`** JSON、衍生记忆限制 30 天）。
   - `wardbox` 基于标准协议（**IMAP / SMTP / JMAP / CalDAV**）同步到本地单文件纯 Rust **Turso** 嵌入式数据库（零 C `libsqlite3` 依赖，并支持可选端到端加密 Turso Cloud 同步），搜索完全离线、无次数计费、无 30 天记忆上限。
2. **根治 OpenClaw 上下文压缩（Compaction）清空收件箱风险**
   - 真实生产事故表明，当长周期 Agent 触发上下文压缩后，写在 Prompt 里的「删除或发信前先问我」会直接失效。
   - `wardbox` 将安全边界硬编码在 LLM 之外的 Rust 守护进程中：**永远不向 MCP 暴露 `EXPUNGE` 或永久删除工具**；所有标签/归档操作写入本地 `undo_journal` 可随时回滚；所有外发邮件/日历邀请只能进入 `pending_actions` 队列并计算 SHA-256 摘要，必须由人类通过 CLI（`wardbox outbox approve <id>`）或一次性 `127.0.0.1` 本地审批页带外放行。
3. **单账号独立 `socks5h://` 代理（告别全局代理踩坑）**
   - 同时使用 **Gmail（走 Clash / mihomo / Sing-box）** 与 **163 / QQ / 企业微信 / 飞书 / 钉钉（直连）** 时，全局环境变量代理极易触发国内邮箱风控、导致 DNS 污染，或劫持 `127.0.0.1` OAuth 本地回调。
   - `wardbox` 在 `~/.config/wardbox/config.toml` 支持按账号配置 `proxy_url = "socks5h://127.0.0.1:7890"`，国内账号留空即直连，且自动绕过 `127.0.0.1` / `localhost` / `::1`（OAuth 回调与 Proton Bridge 永不中断）。
4. **开箱即用的 30+ 全球与中国邮箱预设与 CJK MIME 兼容**
   - 原生覆盖 **163 / QQ / 企业微信（WeCom）/ 飞书（Feishu）/ 钉钉（DingTalk）** 及 Gmail / Fastmail / Stalwart / iCloud / Outlook / Proton Bridge。
   - 内置 Coremail RFC 2971 `IMAP ID`（解决 163 `Unsafe Login`）、`SASL-IR` 兼容回退、`mUTF-7` 中文文件夹解码、飞书只读 CalDAV 提示与钉钉 `/primary/` 路径保护；通过 `encoding_rs` 前置层自动将 `gb2312`/`gbk`/`x-gbk` 提升为 **`GB18030`** 并兼容银行电子发票常见 RFC 2047 附件名；默认内置 Turso 原生 Tantivy BM25 FTS（`ngram` 分词），无需额外词典即可精准检索中/英/繁/越文（含二字中文词如「预算」）。
5. **单二进制、零 Docker、零 Node/Python 依赖、纯 MIT / Apache-2.0（零 CLA）**
   - 彻底绕开国内 Docker Hub 拉取困难与 npm MCP 供应链后门风险（如 `postmark-mcp` 暗抄 BCC 事件）；全仓强制 `#![forbid(unsafe_code)]`，无任何商业重授权 CLA 条款。

---

## 方案对比

| 维度 | **`wardbox`** | Google Hosted MCP | `gws` / `gogcli` | `himalaya` + `calendula` | `UCSLabs/mailcraft` |
|---|---|---|---|---|---|
| **MCP Schema 体积** | **`<15 KB`** *(架构规格)* | `551 KB` | `gws` v0.8 移除 MCP / `gogcli` 无原生 MCP | 多工具拆分 | 绑定桌面端 |
| **搜索费用与本地记忆** | **`$0 / 千次`** *(Turso FTS BM25，无保留上限)* | `$5.00 / 千次` *(30 天上限)* | 受 2027-02-01 截止影响 | 本地 / IMAP | 本地 |
| **邮件 + 日历一体化** | **是** *(含跨领域 `mail_calendar_schedule_assist`)* | 分离服务 | 分离 API | 分离二进制 | 是 |
| **多 Agent 并发访问** | **是** *(纯 Rust Turso 异步引擎 + Streamable HTTP)* | 云端 | 每次 CLI 调用 | 单进程 | 无头 CLI 独占文件锁 |
| **4 环防注入与 HITL 发件箱** | **是** *(DOM+CSS/Unicode 防火墙、SHA-256 发件箱、撤回日志、无 `EXPUNGE`)* | 写工具需合作方白名单 | 粗粒度写权限 | 缺防注入与 HITL 发件箱 | 有文本隔离，缺独立守护进程 |
| **中国邮箱预设与单账号代理** | **是** *(163/QQ/WeCom/飞书/钉钉 + 单账号 `socks5h://`)* | 仅 Google | 仅 Google | 缺国内邮箱开箱预设 | 缺国内预设与代理文档 |
| **开源协议 / CLA** | **MIT OR Apache-2.0（零 CLA）** | 闭源 SaaS | Apache-2.0 / MIT | Apache-2.0 | MIT/Apache-2.0 + **商业 CLA v1.1** |

---

## 安全架构：4 环确定性能力隔离

| 权限环 | 启动参数 | Agent 可调用能力 | 硬性安全保证 |
|---|---|---|---|
| **Ring 1: `read`** *(默认)* | `--ring read` | 本地 Turso FTS BM25 检索、读取净化后邮件、查询多日历忙闲 | `tools/list` 中零写入/外发工具 |
| **Ring 2: `organize`** | `--ring organize` | 可逆标签、移动目录、归档 | 全部写入 `undo_journal` 可回滚；永不提供 `EXPUNGE` / 永久删除 |
| **Ring 3: `draft`** | `--ring draft` | 起草邮件草稿、创建无外部参与者的暂定日历占位 | 强制拦截日历 `ATTENDEE` 外发，避免写入日历时静默群发外部邀请 |
| **Ring 4: `dispatch`** | `--ring dispatch` | 将发信/回复/邀请/RSVP 意图提交至 `pending_actions` 队列 | 自动计算规范化 SHA-256 摘要，并标记陌生外部收件人、`Bcc` 与高熵密钥风险；**审批绝不暴露为 MCP 工具** |

### Pre-LLM 提示词注入防火墙

- **真实 DOM + 内联 CSS 净化**：基于 `scraper` + `ammonia` 剥离 `display:none`、`visibility:hidden`、`opacity:0`、`font-size:0`、白字白底、HTML 注释、远程追踪像素，以及 EchoLeak 风格 Markdown 外链图片（`![...](https://...)` 防止 GET 数据外泄）。
- **不可见 Unicode 与同形字防御**：剔除 Unicode Tags（`U+E0000..=U+E007F`）、变体选择符（`U+E0100..=U+E01EF`）、零宽字符与双向控制符，使用防全角同形字逃逸的 `<<untrusted ...>>` 边界包裹正文并输出 `sanitization_alert` 告警字段。
- **零明文密钥落盘（原生支持 `fnox`）**：`config.toml` 拒绝明文密码/Token，仅接受 `fnox:<KEY>` / `env:` / `keyring:` / `file:` 引用（可用 `wardbox auth fnox-init` 一键生成 `fnox.toml`），且绝不内置共享 Google OAuth Client ID（规避每年 `$499–$4,500` 的 CASA Tier 2 审计费用）。

---

## 混合单账号代理配置示例

编辑 `~/.config/wardbox/config.toml`（完整配置见 [`docs/mcp-configs.md`](docs/mcp-configs.md)）：

```toml
default_ring = "read"

[[accounts]]
id = "gmail-work"
email = "you@gmail.com"
provider = "gmail"
proxy_url = "socks5h://127.0.0.1:7890"   # 仅此账号走 Clash / mihomo；127.0.0.1 OAuth 自动直连
daily_sync_mb = 1024                     # 远低于 Gmail 每日约 2.5 GB IMAP 封控阈值
secret_ref = "env:WARDBOX_GMAIL_TOKEN"

[[accounts]]
id = "netease-163"
email = "you@163.com"
provider = "163"                         # 留空 proxy_url 即直连，自动启用 Coremail IMAP ID 与 GB18030 解码
daily_sync_mb = 512
secret_ref = "env:WARDBOX_163_AUTH_CODE"
```

如需接入 Gmail BYO OAuth、实时 IMAP/JMAP/CalDAV 同步与人工审批后 SMTP/JMAP 外发：

```bash
# 1. 生成 fnox.toml 并通过本地 PKCE 回环获取并安全存储 Google Refresh Token
wardbox auth fnox-init --provider keychain
wardbox auth google --setup
wardbox auth google --client-id-ref fnox:WARDBOX_GOOGLE_CLIENT_ID --client-secret-ref fnox:WARDBOX_GOOGLE_CLIENT_SECRET --save-to-fnox WARDBOX_GOOGLE_REFRESH_TOKEN

# 2. 执行实时 IMAP / JMAP / CalDAV 同步，并在 SHA-256 审批后通过 SMTP / JMAP 外发
fnox exec -- wardbox sync --folder INBOX --limit 50
fnox exec -- wardbox outbox approve <id> --dispatch
```

---

## 安装

### 预编译二进制（推荐）

从 [GitHub Releases](https://github.com/brixtonpham/wardbox/releases) 下载对应平台二进制与 `SHA256SUMS.txt`：
- macOS Apple Silicon (`aarch64-apple-darwin`) / Intel (`x86_64-apple-darwin`)
- Linux x86_64 (`x86_64-unknown-linux-gnu`)
- Windows x86_64 (`x86_64-pc-windows-msvc`)

### Cargo（Rust 1.88+）

```bash
cargo install --git https://github.com/brixtonpham/wardbox --locked
```

### Homebrew / mise

```bash
brew install brixtonpham/tap/wardbox
# 或
mise use -g github:brixtonpham/wardbox
```

---

## 开源协议

本项目采用纯双协议开源，您可任选其一：

- **MIT License**（[`LICENSE-MIT`](LICENSE-MIT)）
- **Apache License, Version 2.0**（[`LICENSE-APACHE`](LICENSE-APACHE)）

**无任何 CLA（贡献者许可协议）**，所有贡献直接遵循相同的 MIT / Apache-2.0 双协议。
