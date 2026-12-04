#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use clap::{Parser, Subcommand};

use wardbox::calendar::{compute_free_busy, expand_events};
use wardbox::config::{byo_google_oauth_guide, default_db_path, provider_presets};
use wardbox::demo::{run_demo, seed_sample_store};
use wardbox::mcp::{generate_bearer_token, serve_http, serve_stdio};
use wardbox::policy::CapabilityRing;
use wardbox::store::Store;
use wardbox::sync::import_path_into_store;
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
    /// Provider presets and BYO Google Cloud OAuth2 setup wizard
    Auth {
        #[command(subcommand)]
        action: AuthCommands,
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
        /// Optional bearer token for Streamable HTTP (random ephemeral token generated if omitted)
        #[arg(long)]
        token: Option<String>,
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
    /// Show BYO Google Cloud OAuth2 setup instructions (zero CASA Tier 2 cost)
    Google {
        #[arg(long)]
        setup: bool,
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
                sample,
                json,
            } => {
                let store = open_store(&store_opts, sample).await?;
                let updated = store
                    .approve_outbox(&id, digest.as_deref(), note.as_deref(), "human-cli")
                    .await?;
                if json {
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
            AuthCommands::Google { setup: _ } => {
                println!("{}", byo_google_oauth_guide());
            }
        },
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
        } => {
            let store = open_store(&store_opts, sample).await?;
            if let Some(addr) = http {
                let bearer = token.unwrap_or_else(generate_bearer_token);
                serve_http(store, ring, addr, bearer).await?;
            } else {
                serve_stdio(store, ring).await?;
            }
        }
        Commands::Ui { sample, port, ring } => {
            let store = open_store(&store_opts, sample).await?;
            serve_web(store, port, ring).await?;
        }
    }

    Ok(())
}
