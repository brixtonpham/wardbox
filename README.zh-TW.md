<p align="center">
  <a href="README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <b>繁體中文</b>
</p>

<p align="center">
  <img src="docs/assets/logo.svg" width="76" height="76" alt="wardbox logo" />
</p>

<h1 align="center">wardbox</h1>

<p align="center">
  <b>以 Rust 打造的本地優先 AI Agent 郵件與行事曆防火牆。</b><br />
  單一靜態執行檔守在信箱與 Agent 之間 — 純 Rust Turso DB 亞毫秒離線檢索、<br />
  進入 LLM 前的提示詞注入清洗，以及外寄前的 SHA-256 人工簽核。
</p>

<p align="center">
  <a href="https://github.com/brixtonpham/wardbox/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/brixtonpham/wardbox/ci.yml?branch=main&label=CI&style=flat-square" alt="CI status" /></a>
  <a href="https://github.com/brixtonpham/wardbox/releases"><img src="https://img.shields.io/github/v/release/brixtonpham/wardbox?style=flat-square&color=1877F2" alt="Latest release" /></a>
  <img src="https://img.shields.io/badge/rust-1.88%2B-CE422B?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.88+" />
  <img src="https://img.shields.io/badge/unsafe-0%20(forbid)-2EA043?style=flat-square" alt="Zero unsafe code" />
  <a href="#授權條款"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-555?style=flat-square" alt="MIT OR Apache-2.0" /></a>
</p>

<p align="center">
  <a href="#15-秒零憑證體驗"><b>快速體驗</b></a> ·
  <a href="#安裝">安裝</a> ·
  <a href="#一鍵串接所有-ai-用戶端">AI 用戶端</a> ·
  <a href="#4-環安全邊界">4 環安全</a> ·
  <a href="#真實帳號同步與-fnox">同步與 fnox</a> ·
  <a href="docs/mcp-configs.md">設定文件</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/studio-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/studio-outbox-light.png" />
    <img src="docs/assets/studio-outbox-light.png" width="900" alt="wardbox 零 JS 本地審核控制台" />
  </picture>
</p>

<p align="center">
  <i>零 JavaScript 本地審核台（<code>127.0.0.1</code>）— 在任何郵件寄出之前自動攔截隱藏密件副本（BCC）、外洩 API Key 與提示詞注入。</i>
</p>

---

## 為什麼需要 `wardbox`

將信箱與行事曆直接交給自主 AI Agent，通常會立刻面臨三個結構性問題：

- **擺脫 `$5 / 1k` 雲端檢索費與 `551 KB` Schema 膨脹。** Google Workspace MCP 按次收費（每 1,000 次檢索 `$5`）、每輪對話塞入 `551 KB` 工具定義，並將於 2027 年 2 月 1 日終止直連 REST 存取。`wardbox` 將郵件同步至純 Rust **Turso DB**，原生支援繁/簡中、英、越語離線 BM25 全文檢索（實測 **`0.13–0.46 ms`**、**`$0 / 1k`**），完整 MCP Schema 僅 **`4.01 KB`**（唯讀環 **`1.60 KB`**，精簡 **`137×`**）。
- **提示詞規則會在長對話壓縮後失效；Rust 不會。** `wardbox` 在內容送入 LLM 前即剝離隱藏 CSS、不可見 Unicode、EchoLeak Markdown 圖片外傳連結以及惡意 `.ics` 外部行事曆邀請。
- **Agent 永遠沒有靜默「寄送」或「永久刪除」權限。** 4 環能力邊界將唯讀、可復原整理（`undo_journal` 一鍵還原）、草稿與外寄徹底隔離；所有外寄意圖都會鎖在規範化 **SHA-256** 摘要佇列中，必須由你帶外簽核，且永不暴露 `EXPUNGE`。

無需 Docker、無需 Node、無需 Electron、零 C SQLite、零 OpenSSL。

---

## 15 秒零憑證體驗

無需設定任何真實信箱帳號，`--sample` 會啟動記憶體版 Turso 沙箱（預載繁/簡中、英、越郵件、週期行事曆衝突與 3 條真實提示詞注入攻擊）：

```bash
# 1. 執行離線防禦、多語系 FTS 基準測試與跨行事曆排程示範
wardbox demo

# 2. 在瀏覽器開啟零 JS 本地審核與收件匣控制台
wardbox ui --sample

# 3. 預覽所有受支援 AI 用戶端的一鍵 MCP 設定（搭配 fnox 金鑰庫）
wardbox integrate all --ring read --with-fnox
```

---

## 安裝

```bash
# mise（推薦）
mise use -g github:brixtonpham/wardbox

# Homebrew
brew install brixtonpham/tap/wardbox

# Cargo（Rust 1.88+ MSRV）
cargo install --git https://github.com/brixtonpham/wardbox --locked
```

macOS（Apple Silicon / Intel）、Linux（`x86_64`）與 Windows（`x86_64`）預編譯檔及 `SHA256SUMS.txt` 可直接於 [GitHub Releases](https://github.com/brixtonpham/wardbox/releases) 下載。

---

## 一鍵串接所有 AI 用戶端

`wardbox integrate` 僅安全合併 `wardbox` 項目，不會覆寫既有 MCP 設定；加上 `--with-fnox` 可自動透過 [`fnox`](https://fnox.jdx.dev/) 注入金鑰：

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

**ChatGPT 與 Claude.ai 遠端連接器（內建完整 OAuth 2.1）：**

```bash
wardbox mcp --ring read --http 127.0.0.1:8787 --public-url https://<your-tunnel>
```

完整範例、Cloudflare Tunnel / Tailscale Funnel 與單帳號 `socks5h://` 代理設定請參閱 [`docs/mcp-configs.md`](docs/mcp-configs.md)。

---

## 真實帳號同步與 `fnox`

`config.toml` 載入時即拒絕明文密碼/Token，所有憑證必須透過 `fnox:<KEY>`、`env:<VAR>`、`keyring:<service>/<account>` 或 `file:<path>` 參照。內建 30+ 全球與亞太服務商預設（Fastmail、Stalwart、Gmail BYO OAuth、iCloud、Outlook、Proton Bridge，含 `Big5` / `GB18030` MIME 編碼與 RFC 2047 檔名相容）。

```bash
# 1. 建立可安全提交的 fnox.toml 金鑰設定檔
wardbox auth fnox-init --provider keychain
fnox set WARDBOX_FASTMAIL_TOKEN

# 2. Gmail / Google Workspace（自帶 GCP OAuth2 本機回環，$0/年 零 CASA 費用）
wardbox auth google --setup
wardbox auth google \
  --client-id-ref fnox:WARDBOX_GOOGLE_CLIENT_ID \
  --client-secret-ref fnox:WARDBOX_GOOGLE_CLIENT_SECRET \
  --save-to-fnox WARDBOX_GOOGLE_REFRESH_TOKEN

# 3. 即時同步 IMAP TLS / JMAP / CalDAV 至本地 Turso DB
wardbox sync --folder INBOX --limit 50

# 4. 驗證 SHA-256 摘要並透過純 Rust SMTP TLS / JMAP 寄出
wardbox outbox approve <id> --digest <sha256> --dispatch
```

---

## 4 環安全邊界

| 環級 | 參數 | Agent 權限 | 硬性結構保證 |
|---|---|---|---|
| **1. `read`** *（預設）* | `--ring read` | 本地 Turso FTS 檢索、讀取清洗後郵件、多行事曆空檔查詢 | `tools/list` 不包含任何寫入工具 |
| **2. `organize`** | `--ring organize` | 可復原標籤、封存、移動資料夾 | 每次異動寫入 `undo_journal` 一鍵還原；永不提供 `EXPUNGE` |
| **3. `draft`** | `--ring draft` | 建立草稿與暫定時段占位（`mail_calendar_schedule_assist`） | 攔截外部 `ATTENDEE` 參數，避免暗中寄出外部邀請 |
| **4. `dispatch`** | `--ring dispatch` | 將寄送/回覆/RSVP 意圖寫入 `pending_actions` 佇列 | 綁定規範化 SHA-256 摘要 + 陌生收件人/BCC/金鑰外洩告警；僅能帶外簽核 |

---

## 授權條款

採 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 雙授權，零 CLA。

---

<p align="center">
  Built in Vietnam 🇻🇳 by <a href="https://github.com/brixtonpham">Brixton Pham</a> (<a href="https://x.com/brixtonpham">@brixtonpham</a>)
</p>
