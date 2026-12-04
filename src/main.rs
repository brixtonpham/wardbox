#![forbid(unsafe_code)]

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Duration, Utc};
use clap::{Parser, Subcommand};
use secrecy::ExposeSecret;

use wardbox::calendar::{compute_free_busy, expand_events};
use wardbox::config::{
    CircuitBreakerConfig, DEFAULT_MICROSOFT_TENANT, WardboxConfig, byo_google_oauth_guide,
    byo_microsoft_oauth_guide, default_config_path, default_db_path, generate_fnox_toml_template,
    provider_presets, resolve_secret_ref, store_secret_in_fnox, validate_microsoft_tenant,
};
use wardbox::demo::{run_demo, seed_sample_store};
use wardbox::dispatch::dispatch_outbox_item;
use wardbox::integrate::{
    IntegrateOptions, IntegrationTarget, generate_snippet_with_options,
    render_human_output_with_options, write_integration_config_with_options,
};
use wardbox::mcp::{McpServer, generate_bearer_token, serve_http_server, serve_stdio_server};
use wardbox::policy::{
    CapabilityRing, TRUSTED_AUTO_APPROVE_ACTOR, TrustedAutoApproveDecision, normalize_email_addr,
};
use wardbox::store::Store;
use wardbox::sync::{
    DEFAULT_GOOGLE_OAUTH_SCOPES, DEFAULT_MICROSOFT_OAUTH_SCOPES, SyncOptions,
    import_path_into_store, run_apple_calendar_jxa, run_google_oauth_loopback,
    run_microsoft_oauth_loopback, sync_account, sync_apple_calendar_account,
    sync_apple_calendar_with_runner,
};
use wardbox::web::serve_web;

#[derive(Parser, Debug)]
#[command(
    name = "wardbox",
    version,
    about = "Local-first Rust Mail & Calendar daemon, Unix CLI, and prompt-injection-safe MCP gateway"
)]
struct Cli {
    /// Optional path to local Turso database (defaults to ~/.local/share/wardbox/wardbox.db)
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    /// Optional Turso Cloud remote sync URL (e.g. libsql://... or https://...); omitted = 100% local-first
    #[arg(long, global = true, env = "WARDBOX_TURSO_URL")]
    turso_url: Option<String>,

    /// Optional Turso Cloud auth token (used only with --turso-url / WARDBOX_TURSO_URL)
    #[arg(
        long,
        global = true,
        env = "WARDBOX_TURSO_AUTH_TOKEN",
        hide_env_values = true
    )]
    turso_auth_token: Option<String>,

    /// Optional base64-encoded Turso Cloud remote encryption key (used only with --turso-url)
    #[arg(
        long,
        global = true,
        env = "WARDBOX_TURSO_ENCRYPTION_KEY",
        hide_env_values = true
    )]
    turso_encryption_key: Option<String>,

    /// Optional path to TOML config file (defaults to ~/.config/wardbox/config.toml)
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run zero-credential security, multilingual Turso FTS BM25, scheduling & HITL outbox demonstration
    Demo {
        #[arg(long)]
        json: bool,
    },
    /// Search local sanitized emails (EN / VI / ZH-CN / ZH-TW via Turso FTS BM25 ngram + fallback)
    Search {
        query: String,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        sample: bool,
        #[arg(long)]
        json: bool,
    },
    /// Read a sanitized, boundary-framed email thread
    Thread {
        id: String,
        #[arg(long)]
        sample: bool,
        #[arg(long)]
        json: bool,
    },
    /// List expanded calendar occurrences (RRULE / EXDATE / RECURRENCE-ID / DST aware)
    Agenda {
        #[arg(long, default_value_t = 7)]
        days: i64,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        sample: bool,
        #[arg(long)]
        json: bool,
    },
    /// Compute merged busy blocks and open candidate meeting slots across all local calendars
    Freebusy {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long, default_value_t = 30)]
        minutes: i64,
        #[arg(long)]
        sample: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect, approve, reject, or launch localhost HITL approval UI for staged outbound actions
    Outbox {
        /// Explicitly opt in to trusted-allowlist policy auto-approval (reads `trusted_recipients` from config.toml)
        #[arg(long, global = true)]
        auto_approve_trusted: bool,
        #[command(subcommand)]
        action: OutboxCommands,
    },
    /// Atomically roll back a reversible organize transaction (mail_tag / mail_archive)
    Undo {
        tx_id: String,
        #[arg(long)]
        sample: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show recent entries from the append-only audit log
    Audit {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        sample: bool,
        #[arg(long)]
        json: bool,
    },
    /// Provider presets, fnox secret templates, and BYO Google/Microsoft OAuth2 setup & loopback flows
    Auth {
        #[command(subcommand)]
        action: AuthCommands,
    },
    /// Sync live IMAP/JMAP mail and universal calendars (CalDAV, ICS feeds, Microsoft Graph, Apple Calendar)
    Sync {
        /// Optional account id from config.toml (syncs all configured accounts if omitted)
        #[arg(long)]
        account: Option<String>,
        /// Mailbox folder to sync (default: INBOX)
        #[arg(long, default_value = "INBOX")]
        folder: String,
        /// Maximum number of recent messages to fetch per account
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Sync local macOS Apple Calendar.app events via JXA (macOS only; works standalone without config.toml)
        #[arg(long)]
        apple_calendar: bool,
        #[arg(long)]
        json: bool,
    },
    /// Import local .eml or .ics files (or directories) through the full sanitizer pipeline
    Import {
        path: PathBuf,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long, default_value = "imported")]
        account: String,
        #[arg(long)]
        json: bool,
    },
    /// Start the compact (<12 KB schema) MCP JSON-RPC 2.0 server over stdio or Streamable HTTP
    Mcp {
        #[arg(long, value_enum, default_value_t = CapabilityRing::Read)]
        ring: CapabilityRing,
        #[arg(long)]
        sample: bool,
        /// Optional bind address (e.g. 127.0.0.1:8787) to serve Streamable HTTP instead of stdio
        #[arg(long)]
        http: Option<SocketAddr>,
        /// Optional bearer / OAuth unlock token for Streamable HTTP (random ephemeral token generated if omitted)
        #[arg(long)]
        token: Option<String>,
        /// Public HTTPS base URL for remote MCP OAuth 2.1 discovery (e.g. https://mail.example.com)
        #[arg(long, env = "WARDBOX_MCP_PUBLIC_URL")]
        public_url: Option<String>,
        /// Explicitly opt in to auto-approving clean Ring 4 outbox intents whose recipients all match `trusted_recipients` in config.toml
        #[arg(long)]
        auto_approve_trusted: bool,
    },
    /// Generate or safely merge MCP & fnox integration configs for AI clients
    Integrate {
        #[arg(value_enum)]
        target: IntegrationTarget,
        #[arg(long, value_enum, default_value_t = CapabilityRing::Read)]
        ring: CapabilityRing,
        /// Wrap MCP stdio command with `fnox exec --` so secrets stay encrypted in fnox
        #[arg(long)]
        with_fnox: bool,
        /// Generate safe autonomous / skip-permissions client setup & launch notes with Rust-enforced 4-ring guardrails
        #[arg(long)]
        yolo_safe: bool,
        /// Safely merge the `wardbox` entry into the client's existing JSON/TOML config file
        #[arg(long)]
        write: bool,
        /// Override destination path when used with --write
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Launch the localhost Astryx Mail, Calendar, Firewall & HITL Outbox Studio
    Ui {
        #[arg(long)]
        sample: bool,
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long, value_enum, default_value_t = CapabilityRing::Dispatch)]
        ring: CapabilityRing,
    },
}

#[derive(Subcommand, Debug)]
enum OutboxCommands {
    List {
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        sample: bool,
        #[arg(long)]
        json: bool,
    },
    Show {
        id: String,
        #[arg(long)]
        sample: bool,
        #[arg(long)]
        json: bool,
    },
    Approve {
        id: Option<String>,
        #[arg(long)]
        digest: Option<String>,
        #[arg(long)]
        note: Option<String>,
        /// Immediately transmit the approved item over JMAP/SMTP after SHA-256 verification
        #[arg(long)]
        dispatch: bool,
        #[arg(long)]
        sample: bool,
        #[arg(long)]
        json: bool,
    },
    Reject {
        id: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        sample: bool,
        #[arg(long)]
        json: bool,
    },
    /// Start the ephemeral 127.0.0.1 localhost HITL approval web console
    Ui {
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long, value_enum, default_value_t = CapabilityRing::Dispatch)]
        ring: CapabilityRing,
        #[arg(long)]
        sample: bool,
    },
}

#[derive(Subcommand, Debug)]
enum AuthCommands {
    /// List built-in global & APAC provider presets with protocol quirks
    Presets {
        #[arg(long)]
        json: bool,
    },
    /// Generate a commit-safe fnox.toml secret manifest for wardbox
    FnoxInit {
        /// Destination path for generated fnox.toml
        #[arg(long, default_value = "fnox.toml")]
        output: PathBuf,
        /// Secret backend provider: keychain, age, 1password, or bitwarden
        #[arg(long, default_value = "keychain")]
        provider: String,
        /// Overwrite existing file at --output
        #[arg(long)]
        force: bool,
    },
    /// Show BYO Google Cloud OAuth2 setup instructions or run loopback PKCE authorization
    Google {
        /// Print the 6-step zero-CASA BYO GCP setup guide
        #[arg(long)]
        setup: bool,
        /// Secret reference for personal Google OAuth Client ID (e.g. fnox:WARDBOX_GOOGLE_CLIENT_ID)
        #[arg(long)]
        client_id_ref: Option<String>,
        /// Secret reference for personal Google OAuth Client Secret (e.g. fnox:WARDBOX_GOOGLE_CLIENT_SECRET)
        #[arg(long)]
        client_secret_ref: Option<String>,
        /// Store returned refresh token directly into fnox under this key via stdin
        #[arg(long)]
        save_to_fnox: Option<String>,
        /// Write returned refresh token to a chmod-600 file path
        #[arg(long)]
        save_to_file: Option<PathBuf>,
        /// Do not attempt to auto-open the system browser
        #[arg(long)]
        no_browser: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show BYO Microsoft Entra ID OAuth2 setup instructions or run loopback PKCE authorization
    Microsoft {
        /// Print the 6-step BYO Microsoft Entra ID setup guide
        #[arg(long)]
        setup: bool,
        /// Secret reference for personal Entra App Client ID (e.g. fnox:WARDBOX_MICROSOFT_CLIENT_ID)
        #[arg(long)]
        client_id_ref: Option<String>,
        /// Optional secret reference for Entra Client Secret (omit for public Desktop PKCE)
        #[arg(long)]
        client_secret_ref: Option<String>,
        /// Entra ID tenant slug (`common`, `consumers`, `organizations`, domain, or tenant UUID)
        #[arg(long, default_value = DEFAULT_MICROSOFT_TENANT)]
        tenant: String,
        /// Store returned refresh token directly into fnox under this key via stdin
        #[arg(long)]
        save_to_fnox: Option<String>,
        /// Write returned refresh token to a chmod-600 file path
        #[arg(long)]
        save_to_file: Option<PathBuf>,
        /// Do not attempt to auto-open the system browser
        #[arg(long)]
        no_browser: bool,
        #[arg(long)]
        json: bool,
    },
}

fn persist_oauth_refresh_token(
    provider_label: &str,
    refresh_token: Option<&str>,
    save_to_fnox: Option<&str>,
    save_to_file: Option<&Path>,
    missing_hint: &str,
) -> Result<Vec<String>> {
    let mut saved_targets: Vec<String> = Vec::new();
    if let Some(fnox_key) = save_to_fnox {
        let refresh = refresh_token.ok_or_else(|| {
            anyhow!("{provider_label} did not return a refresh_token; {missing_hint}")
        })?;
        store_secret_in_fnox(fnox_key, refresh, None, None, None)?;
        saved_targets.push(format!("fnox:{fnox_key}"));
    }
    if let Some(file_path) = save_to_file {
        let refresh = refresh_token.ok_or_else(|| {
            anyhow!("{provider_label} did not return a refresh_token; {missing_hint}")
        })?;
        if let Some(parent) = file_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(file_path, format!("{refresh}\n"))
            .with_context(|| format!("failed writing refresh token to {}", file_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(file_path, fs::Permissions::from_mode(0o600))?;
        }
        saved_targets.push(format!("file:{}", file_path.display()));
    }
    Ok(saved_targets)
}

struct StoreOpts {
    db: Option<PathBuf>,
    turso_url: Option<String>,
    turso_auth_token: Option<String>,
    turso_encryption_key: Option<String>,
}

async fn open_store(opts: &StoreOpts, sample: bool) -> Result<Arc<Store>> {
    if sample {
        let store = Store::open_in_memory().await?;
        seed_sample_store(&store).await?;
        return Ok(Arc::new(store));
    }
    let path = opts.db.clone().unwrap_or_else(default_db_path);
    if let Some(url) = opts
        .turso_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(Arc::new(
            Store::open_remote_sync(
                &path,
                url,
                opts.turso_auth_token.as_deref(),
                opts.turso_encryption_key.as_deref(),
            )
            .await?,
        ));
    }
    Ok(Arc::new(Store::open(&path).await?))
}

fn parse_rfc3339(s: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s.trim())
        .map(|dt| dt.with_timezone(&Utc))
        .with_context(|| format!("invalid RFC3339 timestamp `{s}`"))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
        .context("failed to initialize async runtime")?;
    rt.block_on(async move {
        tokio::spawn(Box::pin(run_cli(cli)))
            .await
            .context("CLI worker task panicked")?
    })
}

async fn run_cli(cli: Cli) -> Result<()> {
    let config_path = cli.config.unwrap_or_else(default_config_path);
    let store_opts = StoreOpts {
        db: cli.db,
        turso_url: cli.turso_url,
        turso_auth_token: cli.turso_auth_token,
        turso_encryption_key: cli.turso_encryption_key,
    };

    match cli.command {
        Commands::Demo { json } => {
            run_demo(json).await?;
        }
        Commands::Search {
            query,
            limit,
            sample,
            json,
        } => {
            let store = open_store(&store_opts, sample).await?;
            let hits = store.search_messages(&query, limit).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
            } else if hits.is_empty() {
                println!("No messages matched `{query}`.");
            } else {
                for h in hits {
                    println!(
                        "[{}] {} | from={} | alerts={} | {}",
                        h.thread_id, h.subject, h.sender, h.alert_count, h.date_iso
                    );
                }
            }
        }
        Commands::Thread { id, sample, json } => {
            let store = open_store(&store_opts, sample).await?;
            let msgs = store.get_thread(&id).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&msgs)?);
            } else if msgs.is_empty() {
                println!("Thread `{id}` not found.");
            } else {
                for m in msgs {
                    println!("=== {} ({}) ===", m.subject, m.id);
                    println!(
                        "From: {} | Folder: {} | Alerts: {}",
                        m.sender,
                        m.folder,
                        m.alerts.len()
                    );
                    println!("{}\n", m.framed_text);
                }
            }
        }
        Commands::Agenda {
            days,
            from,
            to,
            sample,
            json,
        } => {
            let store = open_store(&store_opts, sample).await?;
            let start = match from {
                Some(s) => parse_rfc3339(&s)?,
                None => Utc::now(),
            };
            let end = match to {
                Some(s) => parse_rfc3339(&s)?,
                None => start + Duration::days(days),
            };
            let events = store.list_calendar_events().await?;
            let occs = expand_events(&events, start, end);
            if json {
                println!("{}", serde_json::to_string_pretty(&occs)?);
            } else if occs.is_empty() {
                println!(
                    "No calendar occurrences between {} and {}.",
                    start.to_rfc3339(),
                    end.to_rfc3339()
                );
            } else {
                for o in occs {
                    println!(
                        "{} -> {} [{}] {}{}",
                        o.start_utc.to_rfc3339(),
                        o.end_utc.to_rfc3339(),
                        o.calendar_id,
                        o.summary,
                        if o.is_external_unaccepted {
                            " [UNTRUSTED EXTERNAL INVITE]"
                        } else {
                            ""
                        }
                    );
                }
            }
        }
        Commands::Freebusy {
            from,
            to,
            minutes,
            sample,
            json,
        } => {
            let store = open_store(&store_opts, sample).await?;
            let start = parse_rfc3339(&from)?;
            let end = parse_rfc3339(&to)?;
            let events = store.list_calendar_events().await?;
            let report = compute_free_busy(&events, start, end, minutes);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("Busy blocks ({}):", report.busy.len());
                for b in &report.busy {
                    println!(
                        "  BUSY  {} -> {} ({}m)",
                        b.start_utc.to_rfc3339(),
                        b.end_utc.to_rfc3339(),
                        b.duration_minutes
                    );
                }
                println!("Open slots >= {}m ({}):", minutes, report.free_slots.len());
                for f in &report.free_slots {
                    println!(
                        "  FREE  {} -> {} ({}m)",
                        f.start_utc.to_rfc3339(),
                        f.end_utc.to_rfc3339(),
                        f.duration_minutes
                    );
                }
            }
        }
        Commands::Outbox {
            auto_approve_trusted,
            action,
        } => match action {
            OutboxCommands::List {
                status,
                sample,
                json,
            } => {
                if auto_approve_trusted {
                    bail!("--auto-approve-trusted is only supported on `wardbox outbox approve`");
                }
                let store = open_store(&store_opts, sample).await?;
                let items = store.list_outbox(status.as_deref()).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&items)?);
                } else if items.is_empty() {
                    println!("Outbox is empty.");
                } else {
                    for it in items {
                        let approver = it
                            .approved_by
                            .as_deref()
                            .map(|a| format!(" | approved_by={a}"))
                            .unwrap_or_default();
                        println!(
                            "{} [{}] {} | to={} | warnings={} | sha256={}{}",
                            it.id,
                            it.status,
                            it.kind,
                            it.payload.to.join(","),
                            it.warnings.len(),
                            &it.sha256_digest[..16],
                            approver
                        );
                    }
                }
            }
            OutboxCommands::Show { id, sample, json } => {
                if auto_approve_trusted {
                    bail!("--auto-approve-trusted is only supported on `wardbox outbox approve`");
                }
                let store = open_store(&store_opts, sample).await?;
                let item = store.get_outbox_item(&id).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&item)?);
                } else {
                    println!("ID: {} ({})", item.id, item.status);
                    if let Some(ref approver) = item.approved_by {
                        println!("Approved by: {approver}");
                    }
                    println!("SHA-256: {}", item.sha256_digest);
                    println!(
                        "From: {} -> To: {}",
                        item.payload.from,
                        item.payload.to.join(", ")
                    );
                    if !item.payload.bcc.is_empty() {
                        println!("BCC: {}", item.payload.bcc.join(", "));
                    }
                    println!("Subject: {}", item.payload.subject);
                    for w in &item.warnings {
                        println!("  WARNING [{:?}] {}: {}", w.severity, w.code, w.message);
                    }
                    println!("\n{}", item.payload.body);
                }
            }
            OutboxCommands::Approve {
                id,
                digest,
                note,
                dispatch,
                sample,
                json,
            } => {
                let store = open_store(&store_opts, sample).await?;
                if auto_approve_trusted {
                    let cfg = WardboxConfig::load_from_path(&config_path)?;
                    let trusted = cfg.normalized_trusted_recipients();
                    if trusted.is_empty() {
                        bail!(
                            "trusted_recipients in {} is empty; failing closed — no items auto-approved",
                            config_path.display()
                        );
                    }
                    if let Some(id) = id {
                        let (updated, decision) =
                            store.try_auto_approve_outbox_item(&id, &trusted).await?;
                        if decision.is_approved() && dispatch {
                            let from_norm = normalize_email_addr(&updated.payload.from);
                            let account = cfg
                                .accounts
                                .iter()
                                .find(|a| {
                                    a.id == updated.payload.account
                                        || normalize_email_addr(&a.email) == from_norm
                                })
                                .ok_or_else(|| {
                                    anyhow!(
                                        "no account matching `{}` or `{}` in {}",
                                        updated.payload.account,
                                        updated.payload.from,
                                        config_path.display()
                                    )
                                })?;
                            let receipt = dispatch_outbox_item(
                                &store,
                                account,
                                &updated,
                                TRUSTED_AUTO_APPROVE_ACTOR,
                            )
                            .await?;
                            if json {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&serde_json::json!({
                                        "item": store.get_outbox_item(&updated.id).await?,
                                        "decision": decision,
                                        "receipt": receipt,
                                    }))?
                                );
                            } else {
                                println!(
                                    "Auto-approved & dispatched {} via {} (approved_by={}, sha256={}, transport={})",
                                    receipt.outbox_id,
                                    receipt.protocol,
                                    TRUSTED_AUTO_APPROVE_ACTOR,
                                    receipt.sha256_digest,
                                    receipt.transport_info
                                );
                            }
                        } else if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "item": updated,
                                    "decision": decision,
                                }))?
                            );
                        } else {
                            match decision {
                                TrustedAutoApproveDecision::Approved {
                                    approved_by,
                                    policy,
                                    ..
                                } => {
                                    println!(
                                        "Auto-approved {} (policy={}, approved_by={}, sha256={})",
                                        updated.id, policy, approved_by, updated.sha256_digest
                                    );
                                }
                                TrustedAutoApproveDecision::Denied {
                                    blocking_codes,
                                    reasons,
                                } => {
                                    println!(
                                        "Kept {} pending (blocked by: {}): {}",
                                        updated.id,
                                        blocking_codes.join(", "),
                                        reasons.join("; ")
                                    );
                                }
                            }
                        }
                    } else {
                        let pending_items = store.list_outbox(Some("pending")).await?;
                        let mut approved_items = Vec::new();
                        let mut denied_items = Vec::new();
                        let mut receipts = Vec::new();
                        for pending in pending_items {
                            let (updated, decision) = store
                                .try_auto_approve_outbox_item(&pending.id, &trusted)
                                .await?;
                            if decision.is_approved() {
                                if dispatch {
                                    let from_norm = normalize_email_addr(&updated.payload.from);
                                    let account = cfg
                                        .accounts
                                        .iter()
                                        .find(|a| {
                                            a.id == updated.payload.account
                                                || normalize_email_addr(&a.email) == from_norm
                                        })
                                        .ok_or_else(|| {
                                            anyhow!(
                                                "no account matching `{}` or `{}` in {}",
                                                updated.payload.account,
                                                updated.payload.from,
                                                config_path.display()
                                            )
                                        })?;
                                    let receipt = dispatch_outbox_item(
                                        &store,
                                        account,
                                        &updated,
                                        TRUSTED_AUTO_APPROVE_ACTOR,
                                    )
                                    .await?;
                                    receipts.push(receipt);
                                    approved_items.push(store.get_outbox_item(&updated.id).await?);
                                } else {
                                    approved_items.push(updated);
                                }
                            } else {
                                denied_items.push(serde_json::json!({
                                    "id": updated.id,
                                    "status": updated.status,
                                    "sha256_digest": updated.sha256_digest,
                                    "decision": decision,
                                }));
                            }
                        }
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "approved": approved_items,
                                    "denied": denied_items,
                                    "dispatched": receipts,
                                }))?
                            );
                        } else {
                            println!(
                                "Trusted auto-approve sweep: {} approved, {} kept pending, {} dispatched.",
                                approved_items.len(),
                                denied_items.len(),
                                receipts.len()
                            );
                            for it in &approved_items {
                                println!(
                                    "  APPROVED {} [{}] (approved_by={}, sha256={})",
                                    it.id,
                                    it.status,
                                    it.approved_by
                                        .as_deref()
                                        .unwrap_or(TRUSTED_AUTO_APPROVE_ACTOR),
                                    &it.sha256_digest[..16]
                                );
                            }
                            for d in &denied_items {
                                println!(
                                    "  PENDING  {} (blocked: {})",
                                    d["id"].as_str().unwrap_or(""),
                                    d["decision"]["blocking_codes"]
                                        .as_array()
                                        .map(|arr| arr
                                            .iter()
                                            .filter_map(serde_json::Value::as_str)
                                            .collect::<Vec<_>>()
                                            .join(", "))
                                        .unwrap_or_default()
                                );
                            }
                        }
                    }
                } else {
                    let id = id.ok_or_else(|| {
                        anyhow!(
                            "missing outbox item ID (or pass --auto-approve-trusted to evaluate pending items against trusted_recipients)"
                        )
                    })?;
                    let existing = store.get_outbox_item(&id).await?;
                    let updated = if existing.status == "approved" && dispatch {
                        let recomputed = existing.payload.canonical_sha256();
                        if recomputed != existing.sha256_digest {
                            bail!(
                                "integrity check failed for `{id}`: stored digest {} != recomputed {}",
                                existing.sha256_digest,
                                recomputed
                            );
                        }
                        if let Some(expected) = digest.as_deref() {
                            let trimmed = expected.trim();
                            if !trimmed.is_empty() && !existing.sha256_digest.starts_with(trimmed) {
                                bail!(
                                    "digest mismatch for `{id}`: expected `{trimmed}`, actual `{}`",
                                    existing.sha256_digest
                                );
                            }
                        }
                        existing
                    } else {
                        store
                            .approve_outbox(&id, digest.as_deref(), note.as_deref(), "human-cli")
                            .await?
                    };
                    if dispatch {
                        let cfg = WardboxConfig::load_from_path(&config_path)?;
                        let from_norm = normalize_email_addr(&updated.payload.from);
                        let account = cfg
                            .accounts
                            .iter()
                            .find(|a| {
                                a.id == updated.payload.account
                                    || normalize_email_addr(&a.email) == from_norm
                            })
                            .ok_or_else(|| {
                                anyhow!(
                                    "no account matching `{}` or `{}` in {}",
                                    updated.payload.account,
                                    updated.payload.from,
                                    config_path.display()
                                )
                            })?;
                        let receipt =
                            dispatch_outbox_item(&store, account, &updated, "human-cli").await?;
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "item": store.get_outbox_item(&updated.id).await?,
                                    "receipt": receipt,
                                }))?
                            );
                        } else {
                            println!(
                                "Approved & dispatched {} via {} (sha256={}, transport={})",
                                receipt.outbox_id,
                                receipt.protocol,
                                receipt.sha256_digest,
                                receipt.transport_info
                            );
                        }
                    } else if json {
                        println!("{}", serde_json::to_string_pretty(&updated)?);
                    } else {
                        println!("Approved {} (sha256={})", updated.id, updated.sha256_digest);
                    }
                }
            }
            OutboxCommands::Reject {
                id,
                note,
                sample,
                json,
            } => {
                if auto_approve_trusted {
                    bail!("--auto-approve-trusted is only supported on `wardbox outbox approve`");
                }
                let store = open_store(&store_opts, sample).await?;
                let updated = store
                    .reject_outbox(&id, note.as_deref(), "human-cli")
                    .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&updated)?);
                } else {
                    println!("Rejected {}", updated.id);
                }
            }
            OutboxCommands::Ui { port, ring, sample } => {
                if auto_approve_trusted {
                    bail!("--auto-approve-trusted is only supported on `wardbox outbox approve`");
                }
                let store = open_store(&store_opts, sample).await?;
                serve_web(store, port, ring).await?;
            }
        },
        Commands::Undo {
            tx_id,
            sample,
            json,
        } => {
            let store = open_store(&store_opts, sample).await?;
            let entry = store.undo(&tx_id, "human-cli").await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entry)?);
            } else {
                println!(
                    "Undid {} ({} on {})",
                    entry.tx_id, entry.action, entry.target_id
                );
            }
        }
        Commands::Audit {
            limit,
            sample,
            json,
        } => {
            let store = open_store(&store_opts, sample).await?;
            let entries = store.recent_audit(limit).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else {
                for e in entries {
                    println!(
                        "[{}] {} ({}) {} -> {}",
                        e.ts, e.actor, e.ring, e.action, e.target
                    );
                }
            }
        }
        Commands::Auth { action } => match action {
            AuthCommands::Presets { json } => {
                let presets = provider_presets();
                if json {
                    println!("{}", serde_json::to_string_pretty(&presets)?);
                } else {
                    for p in presets {
                        let ro = if p.quirks.caldav_read_only {
                            " [CalDAV READ-ONLY]"
                        } else {
                            ""
                        };
                        let id_flag = if p.quirks.requires_imap_id {
                            " [IMAP-ID]"
                        } else {
                            ""
                        };
                        println!(
                            "{:<14} | {:<40} | cap={}MB/d{}{}",
                            p.id, p.display_name, p.quirks.daily_mb_cap_recommended, id_flag, ro
                        );
                        if let Some(warn) = p.quirks.caldav_warning {
                            println!("               -> {warn}");
                        }
                    }
                }
            }
            AuthCommands::FnoxInit {
                output,
                provider,
                force,
            } => {
                if output.exists() && !force {
                    bail!(
                        "{} already exists; pass --force to overwrite",
                        output.display()
                    );
                }
                if let Some(parent) = output.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                let template = generate_fnox_toml_template(&provider);
                fs::write(&output, template)
                    .with_context(|| format!("failed writing {}", output.display()))?;
                println!(
                    "Wrote commit-safe fnox manifest ({provider}) to {}",
                    output.display()
                );
                println!("Store secrets via stdin (never CLI argv), e.g.:");
                println!("  printf '%s' \"$SECRET\" | fnox set WARDBOX_IMAP_PASSWORD");
            }
            AuthCommands::Google {
                setup,
                client_id_ref,
                client_secret_ref,
                save_to_fnox,
                save_to_file,
                no_browser,
                json,
            } => {
                if setup || (client_id_ref.is_none() && client_secret_ref.is_none()) {
                    println!("{}", byo_google_oauth_guide());
                } else {
                    let id_ref = client_id_ref.as_deref().ok_or_else(|| {
                        anyhow!("--client-id-ref is required (e.g. fnox:WARDBOX_GOOGLE_CLIENT_ID)")
                    })?;
                    let secret_ref = client_secret_ref.as_deref().ok_or_else(|| {
                        anyhow!(
                            "--client-secret-ref is required (e.g. fnox:WARDBOX_GOOGLE_CLIENT_SECRET)"
                        )
                    })?;
                    let client_id = resolve_secret_ref(id_ref)?;
                    let client_secret = resolve_secret_ref(secret_ref)?;
                    let tokens = run_google_oauth_loopback(
                        client_id.expose_secret(),
                        client_secret.expose_secret(),
                        DEFAULT_GOOGLE_OAUTH_SCOPES,
                        !no_browser,
                    )
                    .await?;

                    let saved_targets = persist_oauth_refresh_token(
                        "Google",
                        tokens.refresh_token.as_deref(),
                        save_to_fnox.as_deref(),
                        save_to_file.as_deref(),
                        "ensure access_type=offline and revoke prior grant if retrying",
                    )?;

                    let summary = serde_json::json!({
                        "authorized": true,
                        "has_refresh_token": tokens.refresh_token.is_some(),
                        "expires_in": tokens.expires_in,
                        "scope": tokens.scope,
                        "saved_to": saved_targets,
                    });
                    if json {
                        println!("{}", serde_json::to_string_pretty(&summary)?);
                    } else {
                        println!(
                            "BYO Google OAuth2 authorization succeeded (refresh_token={}).",
                            if tokens.refresh_token.is_some() {
                                "received"
                            } else {
                                "missing"
                            }
                        );
                        for target in &saved_targets {
                            println!("  Saved refresh token to {target}");
                        }
                        if saved_targets.is_empty() && tokens.refresh_token.is_some() {
                            println!(
                                "  Re-run with --save-to-fnox WARDBOX_GOOGLE_REFRESH_TOKEN or --save-to-file <PATH> to persist it safely."
                            );
                        }
                    }
                }
            }
            AuthCommands::Microsoft {
                setup,
                client_id_ref,
                client_secret_ref,
                tenant,
                save_to_fnox,
                save_to_file,
                no_browser,
                json,
            } => {
                if setup || client_id_ref.is_none() {
                    println!("{}", byo_microsoft_oauth_guide());
                } else {
                    let validated_tenant = validate_microsoft_tenant(&tenant)?;
                    let id_ref = client_id_ref.as_deref().ok_or_else(|| {
                        anyhow!(
                            "--client-id-ref is required (e.g. fnox:WARDBOX_MICROSOFT_CLIENT_ID)"
                        )
                    })?;
                    let client_id = resolve_secret_ref(id_ref)?;
                    let client_secret = match client_secret_ref.as_deref() {
                        Some(r) => Some(resolve_secret_ref(r)?),
                        None => None,
                    };
                    let tokens = run_microsoft_oauth_loopback(
                        client_id.expose_secret(),
                        client_secret.as_ref().map(ExposeSecret::expose_secret),
                        &validated_tenant,
                        DEFAULT_MICROSOFT_OAUTH_SCOPES,
                        !no_browser,
                    )
                    .await?;

                    let saved_targets = persist_oauth_refresh_token(
                        "Microsoft Entra",
                        tokens.refresh_token.as_deref(),
                        save_to_fnox.as_deref(),
                        save_to_file.as_deref(),
                        "ensure `offline_access` delegated permission is granted on your Entra app",
                    )?;

                    let summary = serde_json::json!({
                        "authorized": true,
                        "provider": "microsoft",
                        "tenant": validated_tenant,
                        "has_refresh_token": tokens.refresh_token.is_some(),
                        "expires_in": tokens.expires_in,
                        "scope": tokens.scope,
                        "saved_to": saved_targets,
                    });
                    if json {
                        println!("{}", serde_json::to_string_pretty(&summary)?);
                    } else {
                        println!(
                            "BYO Microsoft Entra OAuth2 authorization succeeded (tenant={validated_tenant}, refresh_token={}).",
                            if tokens.refresh_token.is_some() {
                                "received"
                            } else {
                                "missing"
                            }
                        );
                        for target in &saved_targets {
                            println!("  Saved refresh token to {target}");
                        }
                        if saved_targets.is_empty() && tokens.refresh_token.is_some() {
                            println!(
                                "  Re-run with --save-to-fnox WARDBOX_MICROSOFT_REFRESH_TOKEN or --save-to-file <PATH> to persist it safely."
                            );
                        }
                    }
                }
            }
        },
        Commands::Sync {
            account,
            folder,
            limit,
            apple_calendar,
            json,
        } => {
            let store = open_store(&store_opts, false).await?;
            let opts = SyncOptions {
                folder,
                limit,
                ..SyncOptions::default()
            };
            let reports = if apple_calendar && account.is_none() {
                vec![
                    sync_apple_calendar_with_runner(
                        &store,
                        "apple-calendar",
                        None,
                        512,
                        CircuitBreakerConfig::default(),
                        &opts,
                        run_apple_calendar_jxa,
                    )
                    .await?,
                ]
            } else {
                let cfg = WardboxConfig::load_from_path(&config_path)?;
                let targets: Vec<_> = match account.as_deref() {
                    Some(id) => {
                        let matched: Vec<_> = cfg
                            .accounts
                            .iter()
                            .filter(|a| a.id == id || a.email.eq_ignore_ascii_case(id))
                            .collect();
                        if matched.is_empty() {
                            bail!("account `{id}` not found in {}", config_path.display());
                        }
                        matched
                    }
                    None => {
                        if cfg.accounts.is_empty() {
                            bail!("no accounts configured in {}", config_path.display());
                        }
                        cfg.accounts.iter().collect()
                    }
                };
                let mut out = Vec::with_capacity(targets.len());
                for acc in targets {
                    let mut rep = sync_account(&store, acc, &opts).await?;
                    if apple_calendar && !acc.apple_calendar {
                        let apple_rep = sync_apple_calendar_account(&store, acc, &opts).await?;
                        rep.events_synced += apple_rep.events_synced;
                        rep.alerts_caught += apple_rep.alerts_caught;
                        rep.bytes_transferred += apple_rep.bytes_transferred;
                        rep.warnings.extend(apple_rep.warnings);
                        for src in apple_rep.calendar_sources {
                            if !rep.calendar_sources.contains(&src) {
                                rep.calendar_sources.push(src);
                            }
                        }
                    }
                    out.push(rep);
                }
                out
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&reports)?);
            } else {
                for rep in &reports {
                    let cal_suffix = if rep.calendar_sources.is_empty() {
                        String::new()
                    } else {
                        format!(" calendars={}", rep.calendar_sources.join(","))
                    };
                    println!(
                        "[{}] protocol={}{} emails={} events={} alerts={} bytes={}",
                        rep.account_id,
                        rep.mail_protocol.as_deref().unwrap_or("calendar-only"),
                        cal_suffix,
                        rep.emails_synced,
                        rep.events_synced,
                        rep.alerts_caught,
                        rep.bytes_transferred
                    );
                    for w in &rep.warnings {
                        println!("  warning: {w}");
                    }
                }
            }
        }
        Commands::Import {
            path,
            kind,
            account,
            json,
        } => {
            let store = open_store(&store_opts, false).await?;
            let report = import_path_into_store(&store, &path, kind.as_deref(), &account).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Imported {} email(s), {} calendar event(s) from {} file(s); caught {} sanitization alert(s).",
                    report.emails_imported,
                    report.events_imported,
                    report.files_scanned,
                    report.alerts_caught
                );
            }
        }
        Commands::Mcp {
            ring,
            sample,
            http,
            token,
            public_url,
            auto_approve_trusted,
        } => {
            let store = open_store(&store_opts, sample).await?;
            let server = if auto_approve_trusted {
                let trusted_recipients = if config_path.exists() {
                    let cfg = WardboxConfig::load_from_path(&config_path)?;
                    let rules = cfg.normalized_trusted_recipients();
                    if rules.is_empty() {
                        eprintln!(
                            "wardbox warning: --auto-approve-trusted enabled, but `trusted_recipients` in {} is empty; failing closed to manual HITL approval.",
                            config_path.display()
                        );
                    }
                    rules
                } else {
                    eprintln!(
                        "wardbox warning: --auto-approve-trusted enabled, but config file {} does not exist (`trusted_recipients` is empty); failing closed to manual HITL approval.",
                        config_path.display()
                    );
                    Vec::new()
                };
                McpServer::new(store, ring).with_trusted_auto_approve(true, trusted_recipients)
            } else {
                McpServer::new(store, ring)
            };
            if let Some(addr) = http {
                let bearer = token.unwrap_or_else(generate_bearer_token);
                serve_http_server(Arc::new(server), addr, bearer, public_url).await?;
            } else {
                serve_stdio_server(server).await?;
            }
        }
        Commands::Integrate {
            target,
            ring,
            with_fnox,
            yolo_safe,
            write,
            output,
            json,
        } => {
            let opts = IntegrateOptions {
                with_fnox,
                yolo_safe,
            };
            if write {
                let res =
                    write_integration_config_with_options(target, ring, opts, output.as_deref())?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    let verb = if res.created {
                        "Created"
                    } else {
                        "Merged into"
                    };
                    println!(
                        "{verb} {} (target={}, ring={}, with_fnox={}, yolo_safe={}).",
                        res.path, res.target, res.ring, res.with_fnox, res.yolo_safe
                    );
                    if res.yolo_safe {
                        if let Some(ref launch) = res.yolo_launch_command {
                            println!("Autonomous launch command:\n  {launch}");
                        }
                        println!(
                            "Rust 4-ring guardrails active outside the LLM:\n  - Zero EXPUNGE / permanent delete in any ring (reversible via `wardbox undo`).\n  - Draft `calendar_tentative_hold` blocks external ATTENDEE send-gating.\n  - Dispatch outbox enforces SHA-256 HITL approval (`wardbox outbox approve` / `wardbox outbox ui`; no MCP `approve` tool)."
                        );
                    }
                }
            } else if json {
                if target == IntegrationTarget::All {
                    let items: Vec<_> = IntegrationTarget::CONCRETE_TARGETS
                        .iter()
                        .map(|&t| generate_snippet_with_options(t, ring, opts))
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&items)?);
                } else {
                    let snippet = generate_snippet_with_options(target, ring, opts);
                    println!("{}", serde_json::to_string_pretty(&snippet)?);
                }
            } else {
                print!("{}", render_human_output_with_options(target, ring, opts));
            }
        }
        Commands::Ui { sample, port, ring } => {
            let store = open_store(&store_opts, sample).await?;
            serve_web(store, port, ring).await?;
        }
    }

    Ok(())
}
