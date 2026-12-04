<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b> · <a href="README.zh-TW.md">繁體中文</a>
</p>

<p align="center">
  <img src="docs/assets/logo.svg" width="76" height="76" alt="wardbox logo" />
</p>

<h1 align="center">wardbox</h1>

<p align="center">
  <b>用 Rust 编写的本地优先 AI Agent 邮件与日历防火墙。</b><br />
  单个静态二进制文件挡在邮箱与 Agent 之间 — 纯 Rust Turso DB 亚毫秒离线检索、<br />
  进模型前防提示词注入清洗，以及所有外发操作前的 SHA-256 人工签核。
</p>

<p align="center">
  <a href="https://github.com/brixtonpham/wardbox/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/brixtonpham/wardbox/ci.yml?branch=main&label=CI&style=flat-square" alt="CI status" /></a>
  <a href="https://github.com/brixtonpham/wardbox/releases"><img src="https://img.shields.io/github/v/release/brixtonpham/wardbox?style=flat-square&color=1877F2" alt="Latest release" /></a>
  <img src="https://img.shields.io/badge/rust-1.88%2B-CE422B?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.88+" />
  <img src="https://img.shields.io/badge/unsafe-0%20(forbid)-2EA043?style=flat-square" alt="Zero unsafe code" />
  <a href="#许可证"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-555?style=flat-square" alt="MIT OR Apache-2.0" /></a>
</p>

<p align="center">
  <a href="#15-秒零凭证体验"><b>快速体验</b></a> ·
  <a href="#安装">安装</a> ·
  <a href="#一键接入所有-ai-客户端">AI 客户端</a> ·
  <a href="#4-环安全边界">4 环安全</a> ·
  <a href="#真实账号同步与-fnox">同步与 fnox</a> ·
  <a href="docs/mcp-configs.md">配置文档</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/studio-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/studio-outbox-light.png" />
    <img src="docs/assets/studio-outbox-light.png" width="900" alt="wardbox 零 JS 本地审批控制台" />
  </picture>
</p>

<p align="center">
  <i>零 JavaScript 本地审批台（<code>127.0.0.1</code>）— 在任何邮件发出之前自动拦截隐蔽密送（BCC）、泄露的 API Key 与提示词注入。</i>
</p>

---

## 为什么需要 `wardbox`

把邮箱和日历直接交给自主 AI Agent，通常会立刻撞上三堵墙：

- **告别 `$5 / 1k` 云端检索费与 `551 KB` Schema 膨胀。** Google Workspace MCP 按次计费（每 1,000 次检索 `$5`）、每次对话塞入 `551 KB` 工具定义，并将于 2027 年 2 月 1 日关停直连 REST 访问。`wardbox` 将数据同步至纯 Rust **Turso DB**，支持中/英/越语原生离线 BM25 全文检索（实测 **`0.14–0.46 ms`**、**`$0 / 1k`**），完整 MCP Schema 仅 **`4.01 KB`**（只读环 **`1.60 KB`**，精简 **`137×`**）。
- **靠提示词约束 Agent 会在长对话中失效；Rust 不会。** 上下文压缩会抹掉“发邮件前先问我”之类的系统指令。`wardbox` 在文本进入 LLM 之前就剥离隐藏 CSS、不可见 Unicode、EchoLeak Markdown 图片外带链接以及恶意 `.ics` 外部日历邀请。
- **Agent 永远没有静默“发送”或“永久删除”按钮。** 4 环能力隔离将只读、可撤回整理（`undo_journal` 一键回滚）、草稿与外发彻底拆分；所有外发意图都冻结在规范化 **SHA-256** 摘要队列中，必须由你带外确认，且协议层永不暴露 `EXPUNGE`。

无需 Docker、无需 Node、无需 Electron、零 C SQLite、零 OpenSSL。

---

## 15 秒零凭证体验

无需配置任何真实邮箱账号，`--sample` 会启动内存版 Turso 沙箱（预置中/繁/英/越邮件、周期日历冲突与 3 条真实提示词注入样本）：

```bash
# 1. 运行离线安全拦截、多语言 FTS 基准测试与跨日历排程演示
wardbox demo

# 2. 在浏览器打开零 JS 本地审批与收件箱控制台
wardbox ui --sample

# 3. 预览所有受支持 AI 客户端的一键 MCP 配置（配合 fnox 密钥库）
wardbox integrate all --ring read --with-fnox
```

---

## 安装

```bash
# mise（推荐）
mise use -g github:brixtonpham/wardbox

# Homebrew
brew install brixtonpham/tap/wardbox

# Cargo（Rust 1.88+ MSRV）
cargo install --git https://github.com/brixtonpham/wardbox --locked
```

macOS（Apple Silicon / Intel）、Linux（`x86_64`）与 Windows（`x86_64`）预编译包及 `SHA256SUMS.txt` 可直接在 [GitHub Releases](https://github.com/brixtonpham/wardbox/releases) 下载。

---

## 一键接入所有 AI 客户端

`wardbox integrate` 只会安全合并 `wardbox` 条目，不会覆盖已有 MCP 配置；加上 `--with-fnox` 可自动通过 [`fnox`](https://fnox.jdx.dev/) 注入密钥：

```bash
wardbox integrate claude-code    --ring draft --with-fnox --write
wardbox integrate claude-desktop --ring read  --with-fnox --write
wardbox integrate gemini-cli     --ring read  --with-fnox --write
wardbox integrate agy            --ring read  --with-fnox --write
wardbox integrate codex          --ring draft --with-fnox --write
wardbox integrate cursor         --ring read  --with-fnox --write
wardbox integrate opencode       --ring read  --with-fnox --write
wardbox integrate openclaw       --ring read  --with-fnox --write
```

**ChatGPT 与 Claude.ai 远程连接器（内置完整 OAuth 2.1）：**

```bash
wardbox mcp --ring read --http 127.0.0.1:8787 --public-url https://<your-tunnel>
```

完整配置、Cloudflare Tunnel / Tailscale Funnel 与按账号 `socks5h://`（Clash / mihomo）代理示例请见 [`docs/mcp-configs.md`](docs/mcp-configs.md)。

---

## 真实账号同步与 `fnox`

`config.toml` 加载时会直接拒绝明文密码/Token，所有凭证必须通过 `fnox:<KEY>`、`env:<VAR>`、`keyring:<service>/<account>` 或 `file:<path>` 引用。内置 30+ 国内外邮箱预设（Fastmail、Stalwart、Gmail BYO OAuth、iCloud、Outlook、Proton Bridge，以及 **163 / QQ / 企业微信 / 飞书 / 钉钉** Coremail RFC 2971 `IMAP ID` 与 `GB18030`/`mUTF-7` 兼容）。

```bash
# 1. 生成可安全提交的 fnox.toml 密钥清单
wardbox auth fnox-init --provider keychain
fnox set WARDBOX_FASTMAIL_TOKEN

# 2. Gmail / Google Workspace（自带 GCP OAuth2 回环，$0/年 零 CASA 审计费）
wardbox auth google --setup
wardbox auth google \
  --client-id-ref fnox:WARDBOX_GOOGLE_CLIENT_ID \
  --client-secret-ref fnox:WARDBOX_GOOGLE_CLIENT_SECRET \
  --save-to-fnox WARDBOX_GOOGLE_REFRESH_TOKEN

# 3. 实时同步 IMAP TLS / JMAP / CalDAV 至本地 Turso DB
wardbox sync --folder INBOX --limit 50

# 4. 校验 SHA-256 摘要并通过纯 Rust SMTP TLS / JMAP 发送
wardbox outbox approve <id> --digest <sha256> --dispatch
```

---

## 4 环安全边界

| 环级 | 参数 | Agent 权限 | 硬性结构保证 |
|---|---|---|---|
| **1. `read`** *（默认）* | `--ring read` | 本地 Turso FTS 检索、读取清洗后邮件、多日历忙闲查询 | `tools/list` 不包含任何写操作 |
| **2. `organize`** | `--ring organize` | 可撤回标签、归档、移动目录 | 每次变更写入 `undo_journal` 一键回滚；永不提供 `EXPUNGE` |
| **3. `draft`** | `--ring draft` | 创建草稿与暂定日程占位（`mail_calendar_schedule_assist`） | 拦截外部 `ATTENDEE` 参数，防止悄悄给外部参会人发邀请 |
| **4. `dispatch`** | `--ring dispatch` | 将发送/回复/RSVP 意图写入 `pending_actions` 队列 | 绑定规范化 SHA-256 摘要 + 陌生收件人/BCC/密钥泄露告警；审批只能在带外完成 |

---

## 许可证

采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双许可，零 CLA。

---

<p align="center">
  Built in Vietnam 🇻🇳 by <a href="https://github.com/brixtonpham">Brixton Pham</a> (<a href="https://x.com/brixtonpham">@brixtonpham</a>)
</p>
