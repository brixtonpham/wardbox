# wardbox

Local-first Rust Mail & Calendar daemon, Unix CLI (`--json`), and prompt-injection-safe MCP gateway for AI agents (Claude Code, Claude Desktop, Gemini CLI, Antigravity `agy`, Codex, OpenCode, Cursor, OpenClaw, ChatGPT/Claude.ai Remote Connectors).

Project knowledge lives in `.okf/`. Update it in the same change as the code it describes, and run the validator (`okf validate .okf --strict`).

## Layout

- `src/main.rs` / `src/lib.rs` — CLI entry point and library root (`#![forbid(unsafe_code)]`)
- `src/config.rs` — Account config, `trusted_recipients` allowlist validation, `fnox:<KEY>` / `env:` / `keyring:` / `file:` secret references (`wardbox auth fnox-init`), per-account `socks5h://`/`http://` proxy settings, `ics_urls` SSRF validation, BYO Google/Microsoft Entra OAuth refs, `apple_calendar`, 30+ global/APAC provider presets, daily sync budgets
- `src/store.rs` — Pure-Rust async Turso embedded database (`turso`) with native Tantivy BM25 FTS (`USING fts`, `ngram` tokenizer), optional encrypted Turso Cloud sync, messages, calendar events, `pending_actions` HITL outbox (`pending`/`approved`/`dispatched`/`rejected` + `approved_by` provenance), `undo_journal`, append-only `audit_log`
- `src/sanitize.rs` — Pre-LLM deterministic DOM+CSS HTML sanitizer, invisible Unicode/homoglyph firewall, EchoLeak Markdown image killer, CJK MIME (`encoding_rs` + `mail-parser`) decoder
- `src/calendar.rs` — RFC 5545 iCalendar parser, Microsoft Graph & Apple Calendar JSON parsers, CLDR Windows-to-IANA `TZID` normalizer, deterministic `RRULE` / `RECURRENCE-ID` / `EXDATE` expansion & multi-calendar free/busy calculator
- `src/policy.rs` — 4-Ring Capability Engine (`read` / `organize` / `draft` / `dispatch`), SHA-256 canonical outbox digests, recipient/BCC/secret risk detector, `ATTENDEE` send-gating, fail-closed `trusted_recipients` auto-approve policy (`evaluate_trusted_auto_approve`)
- `src/sync.rs` — Live standard-protocol sync (`wardbox sync` over IMAP/JMAP/CalDAV incl. Google CalDAV OAuth2 Bearer, Outlook/M365 Graph, `.ics`/`webcal://` feeds, macOS Apple Calendar JXA) & provider quirks (Coremail RFC 2971 `IMAP ID`, `mUTF-7` folder decoding, `SASL-IR` fallback, per-account proxy, BYO-GCP `wardbox auth google` & BYO-Entra `wardbox auth microsoft` OAuth2 PKCE loopback flows)
- `src/dispatch.rs` — Outbound SMTP (pure-Rust `lettre` + `rustls`) & JMAP email transmission (`wardbox outbox approve <id> --dispatch`) with SHA-256 integrity re-verification
- `src/mcp.rs` — Compact (<5 KB read / <15 KB full schema) MCP JSON-RPC 2.0 server (`2025-06-18`, `2025-03-26`, `2024-11-05`) over `stdio` and concurrent multi-agent `Streamable HTTP` with optional opt-in `--auto-approve-trusted` and ChatGPT/Claude.ai Remote MCP OAuth 2.1 Authorization Server (RFC 9728 / RFC 8414 / RFC 7591 DCR / PKCE S256 / zero-JS unlock-token consent)
- `src/integrate.rs` — Universal AI client config generator & safe JSON/TOML merger (`wardbox integrate <target> [--with-fnox] [--yolo-safe] [--write] [--output PATH]`) for `claude-code`, `claude-desktop`, `gemini-cli`, `agy`, `codex`, `opencode`, `cursor`, `openclaw`, `chatgpt`, `fnox`, and `all`
- `src/web.rs` — Ephemeral `127.0.0.1` Astryx localhost HITL Studio (`Outbox` incl. `dispatched` filter, `Inbox`, `Calendar`, `Firewall`, `MCP` universal setup cards) with per-run bearer token, strict zero-JS HTTP CSP, and `<iframe sandbox="">` preview
- `src/demo.rs` — Zero-credential `--sample` sandbox preloaded with EN/ZH/TW mail, recurring calendar conflicts, and 3 live indirect prompt-injection attacks
- `tests/` — End-to-end integration tests (MCP stdio + HTTP + OAuth 2.1, `wardbox integrate` safe merge, live IMAP/JMAP/CalDAV sync, SMTP/JMAP dispatch, prompt-injection corpus, CJK MIME, RFC 5545 recurrence golden tests, HITL outbox & undo rollback)

## Commands

- `mise run check` — run `fmt`, `clippy --all-targets -- -D warnings`, and `cargo test`
- `mise run test` — run full Rust test suite
- `mise run demo` — run zero-credential live security & scheduling demo

## Workflow: branch, PR, CI, auto-merge, release

`main` takes changes only through squash-merged PRs. The ruleset "main: merge only on green aggregate and guard" blocks direct pushes, force pushes and deletion of `main`.

1. Branch off `main` with a type prefix: `feat/`, `fix/`, `perf/`, `refactor/`, `docs/`, `ci/`, `build/`, `chore/`, `release/`.
2. Commit with Conventional Commit messages. The PR title is a Conventional Commit too: it becomes the squash commit title, and the PR body becomes its message.
3. Run `mise run check` and `mise run guard` before you push.
4. Run `mise run pr`. It pushes, opens the PR from the commits, and enables `--auto --squash --delete-branch`.
5. The PR merges by itself when the two required checks pass:
   - `aggregate` (`.github/workflows/ci.yml`): fans in fmt, clippy `-D warnings`, tests on Linux/macOS/Windows, the demo smoke test, and MSRV 1.88.
   - `guard` (`.github/workflows/guard.yml`): no AI attribution in files, commits or PR text (`scripts/attribution-guard.sh`), no secrets in history (`gitleaks`), and `okf validate .okf --strict`.
6. GitHub deletes the head branch after the merge.

Releases: bump `version` in `Cargo.toml` (and `Cargo.lock`) in a `release/vX.Y.Z` PR. After it merges, `tag-release.yml` tags `vX.Y.Z` and dispatches `release.yml`, which checks the tag and publishes the binaries. Dependabot patch and minor updates enable auto-merge on their own (`dependabot-automerge.yml`).

## Rules

- `#![forbid(unsafe_code)]` across the entire crate.
- Never bundle a shared Google or Microsoft OAuth Client ID (zero CASA Tier 2 cost; use BYO GCP / Microsoft Entra OAuth2 PKCE loopback + native IMAP/JMAP/CalDAV/ICS).
- Never expose `EXPUNGE`, permanent delete, or direct unapproved send/RSVP tools in MCP `tools/list`.
- Keep default MCP `tools/list` schema strictly under `15 KB`.
- No AI attribution in commits, PR text, code or docs. The `guard` check enforces it.
- All files, commits, and docs stay in English except intentional localized README translations (`README.zh-CN.md`, `README.zh-TW.md`).
