[English](README.md) | [简体中文](README.zh-CN.md) | 繁體中文

# wardbox

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#授權條款)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](#安裝方式)
[![Unsafe Code: Forbidden](https://img.shields.io/badge/unsafe-0%20%28forbid%29-brightgreen.svg)](#安全架構)

**專為 Claude Code、Claude Desktop、Gemini CLI、Antigravity（`agy`）、Codex、OpenCode、Cursor、OpenClaw 與 ChatGPT / Claude.ai 遠端連接器打造的本機優先 Rust 郵件＋行事曆背景服務、Unix CLI（`--json`）與防提示詞注入 MCP 閘道：內建標準 MCP OAuth 2.1 授權伺服器、`fnox` 密鑰保險庫整合、即時 IMAP/JMAP/CalDAV 同步與 SMTP/JMAP 外寄、`<15 KB` 精簡工具 Schema（對比 Google 官方 `551 KB`）、純 Rust Turso 嵌入式資料庫＋原生 Tantivy BM25 全文檢索 `$0 / 千次`（對比 `$5 / 千次`）、不受 2027-02-01 Google Workspace AI Tools Addendum 限制，並內建確定性 4 環人工核准寄件匣（HITL Outbox）。**

---

## 一鍵整合所有 AI 用戶端（`wardbox integrate`）

透過 `wardbox integrate` 一鍵產生或安全合併全部 10 個目標（`claude-code`、`claude-desktop`、`gemini-cli`、`agy`、`codex`、`opencode`、`cursor`、`openclaw`、`chatgpt`、`fnox`），僅寫入 `wardbox` 區塊且完整保留既有 MCP 設定；加上 `--with-fnox` 可自動以 `fnox exec --` 封裝密鑰：

```bash
# 檢視全部 10 個目標的整合指令摘要
wardbox integrate all --ring read

# 安全合併進既有的 JSON / TOML 設定檔
wardbox integrate claude-code --ring draft --with-fnox --write
wardbox integrate gemini-cli  --ring read  --with-fnox --write
wardbox integrate codex       --ring draft --with-fnox --write

# 啟動內建 OAuth 2.1（RFC 9728 / 8414 / 7591 DCR / PKCE S256）供 ChatGPT / Claude.ai 遠端連線
wardbox mcp --ring read --http 127.0.0.1:8787 --public-url https://<your-tunnel>
```

或直接貼上 5 行 stdio 設定（預設唯讀 `read` 環；加上 `--sample` 可於**零真實信箱憑證**下體驗沙盒）：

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

> 全部 10 個目標設定、ChatGPT / Claude.ai 遠端 OAuth 2.1（Cloudflare Tunnel / Tailscale Funnel）、`fnox` 密鑰整合、BYO Google Cloud OAuth 本機回呼授權與單帳號 `socks5h://` 代理教學，請見 [`docs/mcp-configs.md`](docs/mcp-configs.md)。

---

## 15 秒零憑證沙盒試跑

不需綁定任何真實信箱或 OAuth 權杖，直接在終端機實測 3 組間接提示詞注入攔截、繁簡中文＋英文 Turso FTS BM25 全文檢索、多行事曆空檔排程與 SHA-256 核准寄件匣：

```bash
# 1. 啟動內建安全與跨行事曆排程沙盒（內含繁/簡/英郵件、週期會議與 3 組注入攻擊樣本）
wardbox demo

# 2. 測試本機 CJK + 英文 Turso FTS BM25 全文搜尋（零外部請求、$0 / 千次）
wardbox search --sample "invoice"

# 3. 檢視帶外人工核准寄件匣（規範化 SHA-256 摘要與風險標記）
wardbox outbox list --sample

# 4. 直接以沙盒模式啟動精簡 MCP 伺服器
wardbox mcp --sample --ring draft
```

---

## 專為台灣與香港開發者解決的核心痛點

1. **模型無關的 CLI + MCP（特別適合香港跨區與多模型工作流）**
   - 不論你在香港慣用 **OpenCode / Codex / 自託管模型** 繞過單一雲端模型地區限制，或在團隊中混用 Claude Code、OpenClaw 與 Cursor，`wardbox` 同時提供標準 Unix CLI（`--json`）與精簡 MCP（`stdio` + 多 Agent 併發 `Streamable HTTP`），完全不綁定單一 AI 廠商。
2. **正面因應 Google Workspace AI Tools Addendum（2027-02-01 截止）**
   - Google 於 2026 年 11 月公布新條款，要求 AI Agent 於 **2027 年 2 月 1 日**前移出 Workspace REST API，託管 MCP 採按次計費（Gmail 搜尋 **`$5.00 / 1,000 次`**、零免費額度）、單次 `tools/list` 注入 **`551 KB`** JSON、且限制衍生記憶保留 30 天。
   - `wardbox` 透過開放標準協定（**IMAP / SMTP / JMAP / CalDAV**）同步至本機單檔純 Rust **Turso** 嵌入式資料庫（零 C `libsqlite3` 依賴，並支援選配端到端加密 Turso Cloud 同步），查詢完全離線、免按次付費、無 30 天資料限制，且不內建共用 Google OAuth Client ID（零 CASA Tier 2 每年 `$499–$4,500` 稽核費）。
3. **原生 Big5 / GB18030 CJK 編碼前處理與 Turso 原生 Tantivy BM25 繁體中文檢索**
   - 台灣銀行帳單、政府系統與企業舊郵件主機常夾帶非標準 Big5 / CP950 / GBK 標頭與 RFC 2047 檔名。`wardbox` 在解析 MIME 前先經由 `encoding_rs` 進行字元集正規化（支援 `Big5` 與 `GB18030` 升級），免除亂碼與附件解析中斷。
   - 內建 Turso 原生 Tantivy BM25 FTS（`ngram` 分詞，權重 `subject=2.0,sender=1.5,visible_text=1.0`），無須額外架設向量資料庫或載入大型 ONNX 模型，即可毫秒級檢索繁體中文、簡體中文（含二字詞如「預算」）、日文、韓文、越南文與英文郵件。
4. **確定性防提示詞注入與帶外人工核准寄件匣（HITL Outbox）**
   - Prompt 層級的「寄信前先確認」在長對話壓縮或間接提示詞注入下隨時可能失守。
   - `wardbox` 在 LLM 外部以 Rust 強制執行 **4 環權限邊界**、真實 DOM+CSS 隱藏文字剝除、不可見 Unicode 與 EchoLeak Markdown 圖片外洩防護（`![...](https://...)`），且**永遠不提供 `EXPUNGE` 或永久刪除工具**；所有寄信與行事曆外部 `ATTENDEE` 邀請皆須由人類透過 CLI 或一次性 `127.0.0.1` 本機網頁（Bearer Token + 嚴格 CSP + `<iframe sandbox="">`）核准後才會放行。
5. **純 MIT / Apache-2.0 雙授權（無商業重授權 CLA）**
   - 全案單一靜態 Rust 執行檔（`#![forbid(unsafe_code)]`），零 Electron、零 Docker、零 Node/Python 依賴，也沒有商業重授權 CLA 門檻。

---

## 方案比較

| 比較項目 | **`wardbox`** | Google Hosted MCP | `gws` / `gogcli` | `himalaya` + `calendula` | `UCSLabs/mailcraft` |
|---|---|---|---|---|---|
| **MCP 工具清單大小** | **`<15 KB`** *(架構規格)* | `551 KB` | `gws` v0.8 移除 MCP / `gogcli` 無原生 MCP | 多支 CLI 分散 | 與桌面端耦合 |
| **搜尋計費與本機保留** | **`$0 / 千次`** *(Turso FTS BM25，無限期本機檢索)* | `$5.00 / 千次` *(30 天上限)* | 受 2027-02-01 截止衝擊 | 本機 / IMAP | 本機 |
| **郵件＋行事曆整合** | **是** *(含跨領域 `mail_calendar_schedule_assist`)* | 分開服務 | 分開 API | 分離執行檔 | 是 |
| **多 Agent 併發讀寫** | **是** *(純 Rust Turso 非同步引擎 + Streamable HTTP)* | 雲端 | 單次指令呼叫 | 單一行程 | 無頭 CLI 具獨占檔案鎖 |
| **4 環 HITL 與注入防火牆** | **是** *(DOM+CSS/Unicode 過濾、SHA-256 寄件匣、復原日誌、`ATTENDEE` 防線、無 `EXPUNGE`)* | 寫入需合作夥伴資格 | 粗粒度寫入權限 | 缺過濾器與 HITL 寄件匣 | 有顯示分離，缺獨立背景服務 |
| **Big5/CJK 支援與獨立代理** | **是** *(Big5/GB18030 + Turso FTS ngram + 單帳號 `socks5h://`)* | 僅 Google | 僅 Google | 缺亞太預設與 CJK 補強 | 缺亞太設定與繁中文件 |
| **授權條款 / CLA** | **MIT OR Apache-2.0（無 CLA）** | 閉源 SaaS | Apache-2.0 / MIT | Apache-2.0 | MIT/Apache-2.0 + **商業 CLA v1.1** |

---

## 安全架構：4 環權限邊界

| 權限環 | 啟動旗標 | Agent 可執行範圍 | 不可繞過之結構保證 |
|---|---|---|---|
| **Ring 1: `read`** *(預設)* | `--ring read` | 本機 Turso FTS BM25 搜尋、讀取淨化後信件、查詢多行事曆空檔 | `tools/list` 不暴露任何寫入或外寄工具 |
| **Ring 2: `organize`** | `--ring organize` | 可逆標籤、移動資料夾與封存 | 每筆異動寫入 `undo_journal` 可一鍵復原；永無 `EXPUNGE` / 永久刪除 |
| **Ring 3: `draft`** | `--ring draft` | 撰寫郵件草稿與不含外部參與者的暫定行程保留 | 行事曆寫入強制阻擋外部 `ATTENDEE`，避免靜默寄出外部會議邀請 |
| **Ring 4: `dispatch`** | `--ring dispatch` | 將寄信、回覆、邀請或 RSVP 意圖送入 `pending_actions` 佇列 | 鎖定規範化 SHA-256 摘要並偵測陌生外部收件人、`Bcc` 與高熵密鑰；**核准動作絕不以 MCP 工具暴露** |

### 進階設定：`fnox`、BYO Google OAuth、即時同步與外寄

- **`fnox` 密鑰保險庫**（零明文憑證，支援 `fnox:<KEY>`）：
  ```bash
  wardbox auth fnox-init --provider keychain
  ```
- **Gmail BYO GCP OAuth 精靈與本機 PKCE 回呼授權**（將同意畫面切換至 **In Production** 以避免 7 天 `invalid_grant` 過期）：
  ```bash
  wardbox auth google --setup
  wardbox auth google --client-id-ref fnox:WARDBOX_GOOGLE_CLIENT_ID --client-secret-ref fnox:WARDBOX_GOOGLE_CLIENT_SECRET --save-to-fnox WARDBOX_GOOGLE_REFRESH_TOKEN
  ```
- **即時 IMAP / JMAP / CalDAV 同步與核准後 SMTP / JMAP 外寄**：
  ```bash
  fnox exec -- wardbox sync --folder INBOX --limit 50
  fnox exec -- wardbox outbox approve <id> --dispatch
  ```
- **單帳號獨立代理**：於 `~/.config/wardbox/config.toml` 按帳號設定 `proxy_url = "socks5h://127.0.0.1:7890"`，`127.0.0.1` / `localhost` OAuth 回呼與 Proton Mail Bridge 會自動繞過代理。詳細範例請見 [`docs/mcp-configs.md`](docs/mcp-configs.md)。

---

## 安裝方式

### 預編譯執行檔

前往 [GitHub Releases](https://github.com/brixtonpham/wardbox/releases) 下載對應平台壓縮檔與 `SHA256SUMS.txt`：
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

## 授權條款

本專案採雙重授權，您可任選以下其一使用：

- **MIT License**（[`LICENSE-MIT`](LICENSE-MIT)）
- **Apache License, Version 2.0**（[`LICENSE-APACHE`](LICENSE-APACHE)）

**無任何 CLA**，外部貢獻直接沿用相同 MIT / Apache-2.0 雙重授權條款。
