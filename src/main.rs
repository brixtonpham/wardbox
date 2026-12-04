#![forbid(unsafe_code)]

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Duration, Utc};
use clap::{Parser, Subcommand};
use secrecy::ExposeSecret;

use wardbox::calendar::{compute_free_busy, expand_events};
use wardbox::config::{
    WardboxConfig, byo_google_oauth_guide, default_config_path, default_db_path,
    generate_fnox_toml_template, provider_presets, resolve_secret_ref, store_secret_in_fnox,
};
use wardbox::demo::{run_demo, seed_sample_store};
use wardbox::dispatch::dispatch_outbox_item;
use wardbox::integrate::{
    IntegrationTarget, generate_snippet, render_human_output, write_integration_config,
};
use wardbox::mcp::{generate_bearer_token, serve_http, serve_stdio};
use wardbox::policy::{CapabilityRing, normalize_email_addr};
use wardbox::store::Store;
use wardbox::sync::{
    DEFAULT_GOOGLE_OAUTH_SCOPES, SyncOptions, import_path_into_store, run_google_oauth_loopback,
    sync_account,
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
    /// Provider presets, fnox secret templates, and BYO Google Cloud OAuth2 setup/loopback flow
    Auth {
        #[command(subcommand)]
        action: AuthCommands,
    },
    /// Sync live IMAP/JMAP mail and CalDAV calendars for configured accounts into local Turso store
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
        id: String,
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

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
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
        Commands::Outbox { action } => match action {
            OutboxCommands::List {
                status,
                sample,
                json,
            } => {
                let store = open_store(&store_opts, sample).await?;
                let items = store.list_outbox(status.as_deref()).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&items)?);
                } else if items.is_empty() {
                    println!("Outbox is empty.");
                } else {
                    for it in items {
                        println!(
                            "{} [{}] {} | to={} | warnings={} | sha256={}",
                            it.id,
                            it.status,
                            it.kind,
                            it.payload.to.join(","),
                            it.warnings.len(),
                            &it.sha256_digest[..16]
                        );
                    }
                }
            }
            OutboxCommands::Show { id, sample, json } => {
                let store = open_store(&store_opts, sample).await?;
                let item = store.get_outbox_item(&id).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&item)?);
                } else {
                    println!("ID: {} ({})", item.id, item.status);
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
                let updated = store
                    .approve_outbox(&id, digest.as_deref(), note.as_deref(), "human-cli")
                    .await?;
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
            OutboxCommands::Reject {
                id,
                note,
                sample,
                json,
            } => {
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

                    let mut saved_targets: Vec<String> = Vec::new();
                    if let Some(fnox_key) = save_to_fnox.as_deref() {
                        let refresh = tokens.refresh_token.as_deref().ok_or_else(|| {
                            anyhow!(
                                "Google did not return a refresh_token; ensure access_type=offline and revoke prior grant if retrying"
                            )
                        })?;
                        store_secret_in_fnox(fnox_key, refresh, None, None, None)?;
                        saved_targets.push(format!("fnox:{fnox_key}"));
                    }
                    if let Some(file_path) = save_to_file.as_deref() {
                        let refresh = tokens.refresh_token.as_deref().ok_or_else(|| {
                            anyhow!(
                                "Google did not return a refresh_token; ensure access_type=offline and revoke prior grant if retrying"
                            )
                        })?;
                        if let Some(parent) = file_path.parent()
                            && !parent.as_os_str().is_empty()
                        {
                            fs::create_dir_all(parent)?;
                        }
                        fs::write(file_path, format!("{refresh}\n")).with_context(|| {
                            format!("failed writing refresh token to {}", file_path.display())
                        })?;
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            fs::set_permissions(file_path, fs::Permissions::from_mode(0o600))?;
                        }
                        saved_targets.push(format!("file:{}", file_path.display()));
                    }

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
        },
        Commands::Sync {
            account,
            folder,
            limit,
            json,
        } => {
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
            let store = open_store(&store_opts, false).await?;
            let opts = SyncOptions {
                folder,
                limit,
                ..SyncOptions::default()
            };
            let mut reports = Vec::with_capacity(targets.len());
            for acc in targets {
                reports.push(sync_account(&store, acc, &opts).await?);
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&reports)?);
            } else {
                for rep in &reports {
                    println!(
                        "[{}] protocol={} emails={} events={} alerts={} bytes={}",
                        rep.account_id,
                        rep.mail_protocol.as_deref().unwrap_or("caldav-only"),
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
        } => {
            let store = open_store(&store_opts, sample).await?;
            if let Some(addr) = http {
                let bearer = token.unwrap_or_else(generate_bearer_token);
                serve_http(store, ring, addr, bearer, public_url).await?;
            } else {
                serve_stdio(store, ring).await?;
            }
        }
        Commands::Integrate {
            target,
            ring,
            with_fnox,
            write,
            output,
            json,
        } => {
            if write {
                let res = write_integration_config(target, ring, with_fnox, output.as_deref())?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    let verb = if res.created {
                        "Created"
                    } else {
                        "Merged into"
                    };
                    println!(
                        "{verb} {} (target={}, ring={}, with_fnox={}).",
                        res.path, res.target, res.ring, res.with_fnox
                    );
                }
            } else if json {
                if target == IntegrationTarget::All {
                    let items: Vec<_> = IntegrationTarget::CONCRETE_TARGETS
                        .iter()
                        .map(|&t| generate_snippet(t, ring, with_fnox))
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&items)?);
                } else {
                    let snippet = generate_snippet(target, ring, with_fnox);
                    println!("{}", serde_json::to_string_pretty(&snippet)?);
                }
            } else {
                print!("{}", render_human_output(target, ring, with_fnox));
            }
        }
        Commands::Ui { sample, port, ring } => {
            let store = open_store(&store_opts, sample).await?;
            serve_web(store, port, ring).await?;
        }
    }

    Ok(())
}
