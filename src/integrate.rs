#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde::Serialize;
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::policy::CapabilityRing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntegrationTarget {
    #[value(name = "claude-code")]
    ClaudeCode,
    #[value(name = "claude-desktop")]
    ClaudeDesktop,
    #[value(name = "gemini-cli")]
    GeminiCli,
    #[value(name = "agy")]
    Agy,
    #[value(name = "codex")]
    Codex,
    #[value(name = "opencode")]
    Opencode,
    #[value(name = "cursor")]
    Cursor,
    #[value(name = "openclaw")]
    Openclaw,
    #[value(name = "chatgpt")]
    Chatgpt,
    #[value(name = "fnox")]
    Fnox,
    #[value(name = "all")]
    All,
}

impl IntegrationTarget {
    pub const CONCRETE_TARGETS: [IntegrationTarget; 10] = [
        IntegrationTarget::ClaudeCode,
        IntegrationTarget::ClaudeDesktop,
        IntegrationTarget::GeminiCli,
        IntegrationTarget::Agy,
        IntegrationTarget::Codex,
        IntegrationTarget::Opencode,
        IntegrationTarget::Cursor,
        IntegrationTarget::Openclaw,
        IntegrationTarget::Chatgpt,
        IntegrationTarget::Fnox,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::ClaudeDesktop => "claude-desktop",
            Self::GeminiCli => "gemini-cli",
            Self::Agy => "agy",
            Self::Codex => "codex",
            Self::Opencode => "opencode",
            Self::Cursor => "cursor",
            Self::Openclaw => "openclaw",
            Self::Chatgpt => "chatgpt",
            Self::Fnox => "fnox",
            Self::All => "all",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::GeminiCli => "Gemini CLI",
            Self::Agy => "Antigravity CLI (agy)",
            Self::Codex => "OpenAI Codex CLI",
            Self::Opencode => "OpenCode",
            Self::Cursor => "Cursor",
            Self::Openclaw => "OpenClaw",
            Self::Chatgpt => "ChatGPT / Claude.ai Remote MCP (OAuth 2.1)",
            Self::Fnox => "fnox Secret Vault",
            Self::All => "All AI Clients & Secret Vault",
        }
    }

    pub fn supports_write(self) -> bool {
        !matches!(self, Self::Chatgpt | Self::Fnox | Self::All)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IntegrateOptions {
    pub with_fnox: bool,
    pub yolo_safe: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntegrationSnippet {
    pub target: String,
    pub display_name: String,
    pub format: String,
    pub default_path: Option<String>,
    pub supports_write: bool,
    pub ring: String,
    pub with_fnox: bool,
    pub yolo_safe: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yolo_launch_command: Option<String>,
    pub content: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntegrationWriteResult {
    pub target: String,
    pub path: String,
    pub created: bool,
    pub with_fnox: bool,
    pub yolo_safe: bool,
    pub ring: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yolo_launch_command: Option<String>,
}

pub fn yolo_launch_command(target: IntegrationTarget) -> Option<&'static str> {
    match target {
        IntegrationTarget::ClaudeCode => Some("claude --dangerously-skip-permissions"),
        IntegrationTarget::Codex => Some("codex --yolo"),
        IntegrationTarget::Agy => Some("agy --dangerously-skip-permissions"),
        IntegrationTarget::GeminiCli => Some("gemini --yolo"),
        IntegrationTarget::Opencode => Some("opencode run \"<task>\""),
        IntegrationTarget::Openclaw => Some("openclaw"),
        IntegrationTarget::Cursor => {
            Some("cursor .  # enable Agent Auto-Run / YOLO Mode in Cursor Settings")
        }
        IntegrationTarget::ClaudeDesktop => {
            Some("Claude Desktop (Always Allow for wardbox MCP tools)")
        }
        IntegrationTarget::Chatgpt | IntegrationTarget::Fnox | IntegrationTarget::All => None,
    }
}

pub fn yolo_boundary_notes(target: IntegrationTarget, ring: CapabilityRing) -> Vec<String> {
    let mut notes = vec![
        "YOLO-safe 4-ring boundary (zero EXPUNGE / permanent delete): delete and expunge tools do not exist anywhere in MCP tools/list in any ring; organize mutations are reversible via undo_journal (`wardbox undo <tx_id>`).".to_string(),
        "YOLO-safe 4-ring boundary (draft ATTENDEE send-gating): `calendar_tentative_hold` rejects external ATTENDEE entries so tentative holds cannot silently email external guests.".to_string(),
        "YOLO-safe 4-ring boundary (dispatch SHA-256 HITL outbox): `outbox_enqueue_send` hashes every outbound payload with OutboxPayload::canonical_sha256(), scans for Bcc/secret/query-URL exfiltration, and requires out-of-band human approval (`wardbox outbox approve` / `wardbox outbox ui`); no `approve` tool exists in MCP.".to_string(),
        format!(
            "YOLO-safe never silently escalates: MCP stays pinned to `--ring {}` and NEVER automatically appends `--auto-approve-trusted`; trusted-allowlist auto-approval requires explicit `trusted_recipients` in config.toml plus explicit `--auto-approve-trusted`.",
            ring.as_str()
        ),
    ];
    match target {
        IntegrationTarget::Opencode => {
            notes.push(
                "OpenCode YOLO note: `opencode.json` merges `mcp.wardbox` cleanly alongside your agent permission rules without clobbering sibling servers."
                    .to_string(),
            );
        }
        IntegrationTarget::Openclaw => {
            notes.push(
                "OpenClaw YOLO note: context compaction in long-lived loops cannot erode Rust-side 4-ring gates enforced outside the LLM."
                    .to_string(),
            );
        }
        IntegrationTarget::Fnox => {
            notes.push(
                "fnox YOLO note: pair `--with-fnox --yolo-safe` so autonomous coding agents run through `fnox exec --` and never read plaintext credentials."
                    .to_string(),
            );
        }
        _ => {}
    }
    notes
}

pub fn build_command_and_args(ring: CapabilityRing, with_fnox: bool) -> (String, Vec<String>) {
    if with_fnox {
        (
            "fnox".to_string(),
            vec![
                "exec".to_string(),
                "--".to_string(),
                "wardbox".to_string(),
                "mcp".to_string(),
                "--ring".to_string(),
                ring.as_str().to_string(),
            ],
        )
    } else {
        (
            "wardbox".to_string(),
            vec![
                "mcp".to_string(),
                "--ring".to_string(),
                ring.as_str().to_string(),
            ],
        )
    }
}

fn home_dir_path() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn default_config_path(target: IntegrationTarget) -> Option<PathBuf> {
    match target {
        IntegrationTarget::ClaudeCode => Some(PathBuf::from(".mcp.json")),
        IntegrationTarget::ClaudeDesktop => {
            if cfg!(target_os = "macos") {
                Some(
                    home_dir_path()
                        .join("Library")
                        .join("Application Support")
                        .join("Claude")
                        .join("claude_desktop_config.json"),
                )
            } else if cfg!(target_os = "windows") {
                let appdata = std::env::var_os("APPDATA")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| home_dir_path().join("AppData").join("Roaming"));
                Some(appdata.join("Claude").join("claude_desktop_config.json"))
            } else {
                Some(
                    home_dir_path()
                        .join(".config")
                        .join("Claude")
                        .join("claude_desktop_config.json"),
                )
            }
        }
        IntegrationTarget::GeminiCli => Some(home_dir_path().join(".gemini").join("settings.json")),
        IntegrationTarget::Agy => Some(
            home_dir_path()
                .join(".gemini")
                .join("antigravity")
                .join("mcp_config.json"),
        ),
        IntegrationTarget::Codex => Some(home_dir_path().join(".codex").join("config.toml")),
        IntegrationTarget::Opencode => Some(PathBuf::from("opencode.json")),
        IntegrationTarget::Cursor => Some(PathBuf::from(".cursor").join("mcp.json")),
        IntegrationTarget::Openclaw => {
            Some(home_dir_path().join(".openclaw").join("openclaw.json"))
        }
        IntegrationTarget::Chatgpt | IntegrationTarget::Fnox | IntegrationTarget::All => None,
    }
}

fn default_path_label(target: IntegrationTarget) -> Option<String> {
    match target {
        IntegrationTarget::ClaudeCode => Some(".mcp.json".to_string()),
        IntegrationTarget::ClaudeDesktop => {
            if cfg!(target_os = "macos") {
                Some("~/Library/Application Support/Claude/claude_desktop_config.json".to_string())
            } else if cfg!(target_os = "windows") {
                Some("%APPDATA%\\Claude\\claude_desktop_config.json".to_string())
            } else {
                Some("~/.config/Claude/claude_desktop_config.json".to_string())
            }
        }
        IntegrationTarget::GeminiCli => Some("~/.gemini/settings.json".to_string()),
        IntegrationTarget::Agy => Some("~/.gemini/antigravity/mcp_config.json".to_string()),
        IntegrationTarget::Codex => Some("~/.codex/config.toml".to_string()),
        IntegrationTarget::Opencode => Some("opencode.json".to_string()),
        IntegrationTarget::Cursor => Some(".cursor/mcp.json".to_string()),
        IntegrationTarget::Openclaw => Some("~/.openclaw/openclaw.json".to_string()),
        IntegrationTarget::Chatgpt | IntegrationTarget::Fnox | IntegrationTarget::All => None,
    }
}

fn standard_mcp_server_entry(ring: CapabilityRing, with_fnox: bool) -> JsonValue {
    let (command, args) = build_command_and_args(ring, with_fnox);
    json!({
        "command": command,
        "args": args
    })
}

fn opencode_mcp_entry(ring: CapabilityRing, with_fnox: bool) -> JsonValue {
    let (command, mut args) = build_command_and_args(ring, with_fnox);
    let mut full_cmd = Vec::with_capacity(args.len() + 1);
    full_cmd.push(command);
    full_cmd.append(&mut args);
    json!({
        "type": "local",
        "command": full_cmd,
        "enabled": true
    })
}

fn render_codex_toml(ring: CapabilityRing, with_fnox: bool) -> String {
    let (command, args) = build_command_and_args(ring, with_fnox);
    let mut server = toml::map::Map::new();
    server.insert("command".to_string(), toml::Value::String(command));
    server.insert(
        "args".to_string(),
        toml::Value::Array(args.into_iter().map(toml::Value::String).collect()),
    );

    let mut servers = toml::map::Map::new();
    servers.insert("wardbox".to_string(), toml::Value::Table(server));

    let mut root = toml::map::Map::new();
    root.insert("mcp_servers".to_string(), toml::Value::Table(servers));

    toml::to_string_pretty(&toml::Value::Table(root)).unwrap_or_default()
}

pub fn generate_snippet(
    target: IntegrationTarget,
    ring: CapabilityRing,
    with_fnox: bool,
) -> IntegrationSnippet {
    generate_snippet_with_options(
        target,
        ring,
        IntegrateOptions {
            with_fnox,
            yolo_safe: false,
        },
    )
}

pub fn generate_snippet_with_options(
    target: IntegrationTarget,
    ring: CapabilityRing,
    opts: IntegrateOptions,
) -> IntegrationSnippet {
    let with_fnox = opts.with_fnox;
    let yolo_safe = opts.yolo_safe;
    let ring_str = ring.as_str().to_string();
    let launch_cmd = if yolo_safe {
        yolo_launch_command(target).map(str::to_string)
    } else {
        None
    };

    let mut snippet = match target {
        IntegrationTarget::ClaudeCode
        | IntegrationTarget::ClaudeDesktop
        | IntegrationTarget::GeminiCli
        | IntegrationTarget::Agy
        | IntegrationTarget::Cursor
        | IntegrationTarget::Openclaw => {
            let doc = json!({
                "mcpServers": {
                    "wardbox": standard_mcp_server_entry(ring, with_fnox)
                }
            });
            let content = serde_json::to_string_pretty(&doc).unwrap_or_default();
            let mut notes = Vec::new();
            if with_fnox {
                notes.push(
                    "Wrapped with `fnox exec --` so provider tokens stay encrypted inside fnox."
                        .to_string(),
                );
            }
            match target {
                IntegrationTarget::ClaudeCode => {
                    notes.push(
                        "Merge into project `.mcp.json` or run `wardbox integrate claude-code --write`."
                            .to_string(),
                    );
                }
                IntegrationTarget::ClaudeDesktop => {
                    notes.push(
                        "Restart Claude Desktop after writing `claude_desktop_config.json`."
                            .to_string(),
                    );
                }
                IntegrationTarget::GeminiCli => {
                    notes.push(
                        "Adds `mcpServers.wardbox` to `~/.gemini/settings.json` without touching existing settings."
                            .to_string(),
                    );
                }
                IntegrationTarget::Agy => {
                    notes.push(
                        "Adds `mcpServers.wardbox` for Antigravity CLI (`agy`). Use `--output <PATH>` to target a custom profile config."
                            .to_string(),
                    );
                }
                IntegrationTarget::Cursor => {
                    notes.push(
                        "Workspace-scoped `.cursor/mcp.json`; pass `--output ~/.cursor/mcp.json` for global setup."
                            .to_string(),
                    );
                }
                IntegrationTarget::Openclaw => {
                    notes.push(
                        "Ring security note: OpenClaw runs long-lived autonomous loops where context compaction can drop prompt-level guardrails. wardbox enforces the 4-ring boundary in Rust outside the LLM — EXPUNGE and direct unapproved send/RSVP tools never exist in tools/list, and outbound actions always require out-of-band SHA-256 HITL approval."
                            .to_string(),
                    );
                }
                _ => {}
            }
            IntegrationSnippet {
                target: target.as_str().to_string(),
                display_name: target.display_name().to_string(),
                format: "json".to_string(),
                default_path: default_path_label(target),
                supports_write: true,
                ring: ring_str,
                with_fnox,
                yolo_safe,
                yolo_launch_command: launch_cmd,
                content,
                notes,
            }
        }
        IntegrationTarget::Codex => {
            let content = render_codex_toml(ring, with_fnox);
            let mut notes = vec![
                "Merges `[mcp_servers.wardbox]` into `~/.codex/config.toml` while preserving all existing settings and sibling MCP servers."
                    .to_string(),
            ];
            if with_fnox {
                notes.push(
                    "Wrapped with `fnox exec --` so provider tokens stay encrypted inside fnox."
                        .to_string(),
                );
            }
            IntegrationSnippet {
                target: target.as_str().to_string(),
                display_name: target.display_name().to_string(),
                format: "toml".to_string(),
                default_path: default_path_label(target),
                supports_write: true,
                ring: ring_str,
                with_fnox,
                yolo_safe,
                yolo_launch_command: launch_cmd,
                content,
                notes,
            }
        }
        IntegrationTarget::Opencode => {
            let doc = json!({
                "$schema": "https://opencode.ai/config.json",
                "mcp": {
                    "wardbox": opencode_mcp_entry(ring, with_fnox)
                }
            });
            let content = serde_json::to_string_pretty(&doc).unwrap_or_default();
            let mut notes = vec![
                "Merges `mcp.wardbox` into `opencode.json` (pass `--output ~/.config/opencode/opencode.json` for global config)."
                    .to_string(),
            ];
            if with_fnox {
                notes.push(
                    "Wrapped with `fnox exec --` so provider tokens stay encrypted inside fnox."
                        .to_string(),
                );
            }
            IntegrationSnippet {
                target: target.as_str().to_string(),
                display_name: target.display_name().to_string(),
                format: "json".to_string(),
                default_path: default_path_label(target),
                supports_write: true,
                ring: ring_str,
                with_fnox,
                yolo_safe,
                yolo_launch_command: launch_cmd,
                content,
                notes,
            }
        }
        IntegrationTarget::Chatgpt => {
            let launch_prefix = if with_fnox { "fnox exec -- " } else { "" };
            let mut content = format!(
                "# 1. Start wardbox Streamable HTTP MCP with OAuth 2.1 discovery\n\
                 {launch_prefix}wardbox mcp --ring {ring_str} --http 127.0.0.1:8787 --public-url https://<your-tunnel>\n\n\
                 # 2. Expose 127.0.0.1:8787 over HTTPS via Cloudflare Tunnel or Tailscale Funnel\n\
                 cloudflared tunnel --url http://127.0.0.1:8787\n\
                 # OR:\n\
                 tailscale funnel 8787\n\n\
                 # 3. Connect in ChatGPT Web/Desktop Custom Connectors or Claude.ai Remote Connectors\n\
                 #    Server URL: https://<your-tunnel>/mcp\n\
                 #    Auth Mode : OAuth 2.1 (auto-discovered via /.well-known/oauth-protected-resource\n\
                 #                and /.well-known/oauth-authorization-server, DCR /oauth/register, PKCE S256)\n\
                 #    Consent   : Paste the per-run local unlock token printed by `wardbox mcp` at startup."
            );
            if yolo_safe {
                content.push_str(
                    "\n\n# 4. YOLO-safe boundary: remote MCP connectors stay pinned to `--ring ",
                );
                content.push_str(&ring_str);
                content.push_str(
                    "` with zero EXPUNGE, zero MCP approve tool, and out-of-band SHA-256 HITL approval (`wardbox outbox approve` / `wardbox outbox ui`).",
                );
            }
            IntegrationSnippet {
                target: target.as_str().to_string(),
                display_name: target.display_name().to_string(),
                format: "guide".to_string(),
                default_path: None,
                supports_write: false,
                ring: ring_str,
                with_fnox,
                yolo_safe,
                yolo_launch_command: launch_cmd,
                content,
                notes: vec![
                    "OAuth 2.1 consent page is zero-JS with strict CSP (`default-src 'none'; style-src 'unsafe-inline'`)."
                        .to_string(),
                    "401 responses on /mcp advertise RFC 9728 `WWW-Authenticate: Bearer resource_metadata=...` for automatic discovery."
                        .to_string(),
                    "Set `WARDBOX_MCP_PUBLIC_URL` instead of `--public-url` when running under a process manager."
                        .to_string(),
                ],
            }
        }
        IntegrationTarget::Fnox => {
            let yolo_flag = if yolo_safe { " --yolo-safe" } else { "" };
            let content = format!(
                "# 1. Generate a commit-safe fnox.toml secret manifest\n\
                 wardbox auth fnox-init --provider keychain\n\n\
                 # 2. Store secrets in your encrypted fnox vault (never plaintext in config.toml)\n\
                 fnox set WARDBOX_FASTMAIL_TOKEN\n\
                 fnox set WARDBOX_GOOGLE_CLIENT_ID\n\
                 fnox set WARDBOX_GOOGLE_CLIENT_SECRET\n\n\
                 # 3. Reference secrets in ~/.config/wardbox/config.toml using `fnox:<KEY>`\n\
                 #    password_ref = \"fnox:WARDBOX_FASTMAIL_TOKEN\"\n\
                 #    oauth_client_id_ref = \"fnox:WARDBOX_GOOGLE_CLIENT_ID\"\n\
                 #    oauth_client_secret_ref = \"fnox:WARDBOX_GOOGLE_CLIENT_SECRET\"\n\n\
                 # 4. Run wardbox CLI, live sync, or MCP via `fnox exec`\n\
                 fnox exec -- wardbox sync\n\
                 fnox exec -- wardbox mcp --ring {ring_str}\n\n\
                 # 5. Generate any AI client config pre-wrapped in `fnox exec --`\n\
                 wardbox integrate claude-code --ring {ring_str} --with-fnox{yolo_flag} --write"
            );
            IntegrationSnippet {
                target: target.as_str().to_string(),
                display_name: target.display_name().to_string(),
                format: "guide".to_string(),
                default_path: Some("fnox.toml".to_string()),
                supports_write: false,
                ring: ring_str,
                with_fnox: true,
                yolo_safe,
                yolo_launch_command: launch_cmd,
                content,
                notes: vec![
                    "Use `wardbox auth fnox-init` to write a starter `fnox.toml` for keychain, age, 1password, or bitwarden."
                        .to_string(),
                    "Pass `--with-fnox` to any `wardbox integrate <client>` command to wrap MCP launch in `fnox exec --`."
                        .to_string(),
                ],
            }
        }
        IntegrationTarget::All => {
            let mut lines = Vec::new();
            if yolo_safe {
                lines.push(format!(
                    "wardbox Universal AI Client Integrations (ring={}, with_fnox={}, yolo_safe=true):",
                    ring.as_str(),
                    with_fnox
                ));
            } else {
                lines.push(format!(
                    "wardbox Universal AI Client Integrations (ring={}, with_fnox={}):",
                    ring.as_str(),
                    with_fnox
                ));
            }
            lines.push(String::new());
            let yolo_flag = if yolo_safe { " --yolo-safe" } else { "" };
            for t in IntegrationTarget::CONCRETE_TARGETS {
                let path =
                    default_path_label(t).unwrap_or_else(|| "(interactive guide)".to_string());
                let write_flag = if t.supports_write() { " --write" } else { "" };
                let fnox_flag = if with_fnox && t != IntegrationTarget::Fnox {
                    " --with-fnox"
                } else {
                    ""
                };
                let launch_suffix = if yolo_safe {
                    yolo_launch_command(t)
                        .map(|cmd| format!("  | launch: {cmd}"))
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                lines.push(format!(
                    "- {:<15} {:<36} -> wardbox integrate {} --ring {}{}{}{}{}",
                    t.as_str(),
                    path,
                    t.as_str(),
                    ring.as_str(),
                    fnox_flag,
                    yolo_flag,
                    write_flag,
                    launch_suffix
                ));
            }
            IntegrationSnippet {
                target: target.as_str().to_string(),
                display_name: target.display_name().to_string(),
                format: "summary".to_string(),
                default_path: None,
                supports_write: false,
                ring: ring_str,
                with_fnox,
                yolo_safe,
                yolo_launch_command: launch_cmd,
                content: lines.join("\n"),
                notes: vec![
                    "Run `wardbox integrate <target>` to print the config or guide, and add `--write` (with optional `--output <PATH>`) to safely merge into an existing JSON/TOML config."
                        .to_string(),
                ],
            }
        }
    };

    if yolo_safe {
        snippet.notes.extend(yolo_boundary_notes(target, ring));
    }
    snippet
}

pub fn write_integration_config(
    target: IntegrationTarget,
    ring: CapabilityRing,
    with_fnox: bool,
    output_override: Option<&Path>,
) -> Result<IntegrationWriteResult> {
    write_integration_config_with_options(
        target,
        ring,
        IntegrateOptions {
            with_fnox,
            yolo_safe: false,
        },
        output_override,
    )
}

pub fn write_integration_config_with_options(
    target: IntegrationTarget,
    ring: CapabilityRing,
    opts: IntegrateOptions,
    output_override: Option<&Path>,
) -> Result<IntegrationWriteResult> {
    let with_fnox = opts.with_fnox;
    if !target.supports_write() {
        bail!(
            "target `{}` is an instructional guide and does not support --write (use `wardbox auth fnox-init` for fnox.toml, or choose a concrete client config target)",
            target.as_str()
        );
    }

    let path = match output_override {
        Some(p) => p.to_path_buf(),
        None => default_config_path(target).ok_or_else(|| {
            anyhow::anyhow!("no default config path available for `{}`", target.as_str())
        })?,
    };

    let created = !path.exists();
    let existing = if path.exists() {
        Some(
            fs::read_to_string(&path)
                .with_context(|| format!("failed to read existing config at {}", path.display()))?,
        )
    } else {
        None
    };

    let merged = match target {
        IntegrationTarget::Codex => merge_codex_toml(existing.as_deref(), ring, with_fnox)?,
        IntegrationTarget::Opencode => merge_json_config(
            existing.as_deref(),
            "mcp",
            opencode_mcp_entry(ring, with_fnox),
            true,
        )?,
        IntegrationTarget::ClaudeCode
        | IntegrationTarget::ClaudeDesktop
        | IntegrationTarget::GeminiCli
        | IntegrationTarget::Agy
        | IntegrationTarget::Cursor
        | IntegrationTarget::Openclaw => merge_json_config(
            existing.as_deref(),
            "mcpServers",
            standard_mcp_server_entry(ring, with_fnox),
            false,
        )?,
        IntegrationTarget::Chatgpt | IntegrationTarget::Fnox | IntegrationTarget::All => {
            unreachable!("checked supports_write above")
        }
    };

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create parent directory {}", parent.display()))?;
    }

    fs::write(&path, merged)
        .with_context(|| format!("failed to write merged config to {}", path.display()))?;

    Ok(IntegrationWriteResult {
        target: target.as_str().to_string(),
        path: path.display().to_string(),
        created,
        with_fnox,
        yolo_safe: opts.yolo_safe,
        ring: ring.as_str().to_string(),
        yolo_launch_command: if opts.yolo_safe {
            yolo_launch_command(target).map(str::to_string)
        } else {
            None
        },
    })
}

fn merge_json_config(
    existing: Option<&str>,
    container_key: &str,
    entry: JsonValue,
    add_opencode_schema_if_new: bool,
) -> Result<String> {
    let mut root_obj = match existing.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let val: JsonValue = serde_json::from_str(raw)
                .context("existing JSON config is not valid JSON; refusing to overwrite")?;
            match val {
                JsonValue::Object(map) => map,
                _ => bail!("existing JSON config root must be a JSON object"),
            }
        }
        None => {
            let mut map = JsonMap::new();
            if add_opencode_schema_if_new {
                map.insert(
                    "$schema".to_string(),
                    JsonValue::String("https://opencode.ai/config.json".to_string()),
                );
            }
            map
        }
    };

    let container = root_obj
        .entry(container_key.to_string())
        .or_insert_with(|| JsonValue::Object(JsonMap::new()));

    let Some(servers_map) = container.as_object_mut() else {
        bail!("existing `{container_key}` field is not a JSON object; refusing to overwrite");
    };

    servers_map.insert("wardbox".to_string(), entry);

    let mut out = serde_json::to_string_pretty(&JsonValue::Object(root_obj))?;
    out.push('\n');
    Ok(out)
}

fn merge_codex_toml(
    existing: Option<&str>,
    ring: CapabilityRing,
    with_fnox: bool,
) -> Result<String> {
    let mut root_table = match existing.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let val: toml::Value = raw
                .parse()
                .context("existing TOML config is not valid TOML; refusing to overwrite")?;
            match val {
                toml::Value::Table(tbl) => tbl,
                _ => bail!("existing TOML config root must be a table"),
            }
        }
        None => toml::map::Map::new(),
    };

    let servers_val = root_table
        .entry("mcp_servers".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));

    let Some(servers_table) = servers_val.as_table_mut() else {
        bail!("existing `mcp_servers` field in TOML is not a table; refusing to overwrite");
    };

    let (command, args) = build_command_and_args(ring, with_fnox);
    let mut wardbox_table = toml::map::Map::new();
    wardbox_table.insert("command".to_string(), toml::Value::String(command));
    wardbox_table.insert(
        "args".to_string(),
        toml::Value::Array(args.into_iter().map(toml::Value::String).collect()),
    );

    servers_table.insert("wardbox".to_string(), toml::Value::Table(wardbox_table));

    let mut out = toml::to_string_pretty(&toml::Value::Table(root_table))?;
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

pub fn render_human_output(
    target: IntegrationTarget,
    ring: CapabilityRing,
    with_fnox: bool,
) -> String {
    render_human_output_with_options(
        target,
        ring,
        IntegrateOptions {
            with_fnox,
            yolo_safe: false,
        },
    )
}

pub fn render_human_output_with_options(
    target: IntegrationTarget,
    ring: CapabilityRing,
    opts: IntegrateOptions,
) -> String {
    let snippet = generate_snippet_with_options(target, ring, opts);
    let mut out = String::new();
    out.push_str(&format!(
        "=== {} ({}) ===\n",
        snippet.display_name, snippet.target
    ));
    if let Some(ref path) = snippet.default_path {
        out.push_str(&format!("Default path: {path}\n"));
    }
    if snippet.yolo_safe {
        out.push_str(&format!(
            "Ring: {} | fnox wrapper: {} | YOLO-safe mode: enabled\n\n",
            snippet.ring, snippet.with_fnox
        ));
    } else {
        out.push_str(&format!(
            "Ring: {} | fnox wrapper: {}\n\n",
            snippet.ring, snippet.with_fnox
        ));
    }
    if let Some(ref launch) = snippet.yolo_launch_command {
        out.push_str(&format!("Autonomous launch command:\n  {launch}\n\n"));
    }
    out.push_str(&snippet.content);
    if !snippet.content.ends_with('\n') {
        out.push('\n');
    }
    if !snippet.notes.is_empty() {
        out.push('\n');
        for note in &snippet.notes {
            out.push_str(&format!("Note: {note}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_all_ten_targets_and_fnox_wrapper() {
        for target in IntegrationTarget::CONCRETE_TARGETS {
            let plain = generate_snippet(target, CapabilityRing::Read, false);
            assert_eq!(plain.target, target.as_str());
            assert!(!plain.content.is_empty());

            let wrapped = generate_snippet(target, CapabilityRing::Draft, true);
            assert!(wrapped.with_fnox);
            assert!(wrapped.content.contains("fnox"));
        }
        let summary = generate_snippet(IntegrationTarget::All, CapabilityRing::Read, false);
        assert!(summary.content.contains("claude-code"));
        assert!(summary.content.contains("chatgpt"));
        assert!(summary.content.contains("openclaw"));
    }

    #[test]
    fn json_and_toml_safe_merge_preserves_siblings() {
        let tmp = tempfile::tempdir().unwrap();

        let json_path = tmp.path().join(".mcp.json");
        fs::write(
            &json_path,
            r#"{"mcpServers":{"existing":{"command":"foo","args":["bar"]}},"otherKey":true}"#,
        )
        .unwrap();
        let res = write_integration_config(
            IntegrationTarget::ClaudeCode,
            CapabilityRing::Organize,
            true,
            Some(&json_path),
        )
        .unwrap();
        assert!(!res.created);
        let parsed: JsonValue =
            serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(parsed["otherKey"], true);
        assert_eq!(parsed["mcpServers"]["existing"]["command"], "foo");
        assert_eq!(parsed["mcpServers"]["wardbox"]["command"], "fnox");
        assert_eq!(
            parsed["mcpServers"]["wardbox"]["args"],
            json!(["exec", "--", "wardbox", "mcp", "--ring", "organize"])
        );

        let toml_path = tmp.path().join("config.toml");
        fs::write(
            &toml_path,
            "model = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"other-mcp\"\nargs = [\"serve\"]\n",
        )
        .unwrap();
        write_integration_config(
            IntegrationTarget::Codex,
            CapabilityRing::Draft,
            true,
            Some(&toml_path),
        )
        .unwrap();
        let parsed_toml: toml::Value = fs::read_to_string(&toml_path).unwrap().parse().unwrap();
        assert_eq!(parsed_toml["model"].as_str(), Some("gpt-5"));
        assert_eq!(
            parsed_toml["mcp_servers"]["other"]["command"].as_str(),
            Some("other-mcp")
        );
        assert_eq!(
            parsed_toml["mcp_servers"]["wardbox"]["command"].as_str(),
            Some("fnox")
        );
    }

    #[test]
    fn yolo_safe_generates_launch_commands_and_preserves_ring_without_auto_approve() {
        let opts = IntegrateOptions {
            with_fnox: false,
            yolo_safe: true,
        };
        let expected_launches = [
            (
                IntegrationTarget::ClaudeCode,
                Some("claude --dangerously-skip-permissions"),
            ),
            (IntegrationTarget::Codex, Some("codex --yolo")),
            (
                IntegrationTarget::Agy,
                Some("agy --dangerously-skip-permissions"),
            ),
            (IntegrationTarget::GeminiCli, Some("gemini --yolo")),
            (IntegrationTarget::Opencode, Some("opencode run \"<task>\"")),
            (IntegrationTarget::Openclaw, Some("openclaw")),
            (
                IntegrationTarget::Cursor,
                Some("cursor .  # enable Agent Auto-Run / YOLO Mode in Cursor Settings"),
            ),
            (
                IntegrationTarget::ClaudeDesktop,
                Some("Claude Desktop (Always Allow for wardbox MCP tools)"),
            ),
            (IntegrationTarget::Chatgpt, None),
            (IntegrationTarget::Fnox, None),
            (IntegrationTarget::All, None),
        ];

        for (target, expected_cmd) in expected_launches {
            let snip = generate_snippet_with_options(target, CapabilityRing::Draft, opts);
            assert!(snip.yolo_safe);
            assert_eq!(snip.yolo_launch_command.as_deref(), expected_cmd);
            assert!(
                !snip.content.contains("--auto-approve-trusted"),
                "target `{}` must NEVER silently inject --auto-approve-trusted",
                target.as_str()
            );
            let joined_notes = snip.notes.join("\n");
            assert!(joined_notes.contains("EXPUNGE"));
            assert!(joined_notes.contains("ATTENDEE"));
            assert!(joined_notes.contains("SHA-256"));

            let human = render_human_output_with_options(target, CapabilityRing::Draft, opts);
            assert!(human.contains("YOLO-safe mode: enabled"));
            if let Some(cmd) = expected_cmd {
                assert!(human.contains(cmd));
            }
        }

        // Verify safe merge still preserves siblings and stays pinned to --ring without --auto-approve-trusted
        let tmp = tempfile::tempdir().unwrap();
        let json_path = tmp.path().join(".mcp.json");
        fs::write(
            &json_path,
            r#"{"mcpServers":{"sibling":{"command":"s","args":[]}}}"#,
        )
        .unwrap();
        let res = write_integration_config_with_options(
            IntegrationTarget::ClaudeCode,
            CapabilityRing::Read,
            opts,
            Some(&json_path),
        )
        .unwrap();
        assert!(res.yolo_safe);
        assert_eq!(
            res.yolo_launch_command.as_deref(),
            Some("claude --dangerously-skip-permissions")
        );
        let written: JsonValue =
            serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(written["mcpServers"]["sibling"]["command"], "s");
        assert_eq!(
            written["mcpServers"]["wardbox"]["args"],
            json!(["mcp", "--ring", "read"])
        );
    }
}
