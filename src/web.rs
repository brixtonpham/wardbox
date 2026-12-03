#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::{Form, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Deserialize;

use crate::mcp::{McpServer, constant_time_eq, generate_bearer_token};
use crate::policy::{CapabilityRing, RiskSeverity};
use crate::sanitize::html_escape;
use crate::store::Store;

pub const STRICT_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; frame-src 'self'";

#[derive(Clone)]
struct WebState {
    store: Arc<Store>,
    token: String,
    ring: CapabilityRing,
}

#[derive(Deserialize)]
struct AuthQuery {
    token: Option<String>,
    msg: Option<String>,
}

#[derive(Deserialize)]
struct OutboxDecisionForm {
    token: String,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize)]
struct UndoForm {
    token: String,
}

pub fn build_web_router(store: Arc<Store>, token: String, ring: CapabilityRing) -> Router {
    let state = WebState { store, token, ring };
    Router::new()
        .route("/", get(handle_dashboard))
        .route("/outbox/{id}/approve", post(handle_approve))
        .route("/outbox/{id}/reject", post(handle_reject))
        .route("/undo/{tx_id}", post(handle_undo))
        .layer(middleware::from_fn(apply_security_headers))
        .with_state(state)
}

async fn apply_security_headers(req: axum::extract::Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        "Content-Security-Policy",
        HeaderValue::from_static(STRICT_CSP),
    );
    headers.insert(
        "X-Content-Type-Options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("X-Frame-Options", HeaderValue::from_static("DENY"));
    headers.insert("Referrer-Policy", HeaderValue::from_static("no-referrer"));
    headers.insert("Cache-Control", HeaderValue::from_static("no-store"));
    resp
}

fn check_token(expected: &str, supplied: Option<&str>, headers: &HeaderMap) -> bool {
    if let Some(tok) = supplied
        && constant_time_eq(tok.as_bytes(), expected.as_bytes())
    {
        return true;
    }
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes()))
}

async fn handle_dashboard(
    State(state): State<WebState>,
    Query(q): Query<AuthQuery>,
    headers: HeaderMap,
) -> Response {
    if !check_token(&state.token, q.token.as_deref(), &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Html("<h1>401 Unauthorized</h1><p>Missing or invalid ephemeral wardbox token.</p>"),
        )
            .into_response();
    }

    let stats = match state.store.stats() {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html(format!(
                    "<pre>Error loading stats: {}</pre>",
                    html_escape(&err.to_string())
                )),
            )
                .into_response();
        }
    };
    let outbox = state.store.list_outbox(None).unwrap_or_default();
    let mail_alerts = state
        .store
        .list_messages_with_alerts(30)
        .unwrap_or_default();
    let cal_alerts: Vec<_> = state
        .store
        .list_calendar_events()
        .unwrap_or_default()
        .into_iter()
        .filter(|e| !e.alerts.is_empty())
        .collect();
    let undos = state.store.list_undo_entries(20).unwrap_or_default();
    let audits = state.store.recent_audit(20).unwrap_or_default();
    let mcp_bytes = McpServer::tools_list_json_bytes(state.ring);

    let flash_banner = q
        .msg
        .as_deref()
        .map(|m| {
            format!(
                "<div class=\"banner\">Action completed: <strong>{}</strong></div>",
                html_escape(m)
            )
        })
        .unwrap_or_default();

    let mut outbox_cards = String::new();
    if outbox.is_empty() {
        outbox_cards.push_str("<p class=\"muted\">No outbox actions queued.</p>");
    } else {
        for item in &outbox {
            let mut badges = String::new();
            for w in &item.warnings {
                let cls = match w.severity {
                    RiskSeverity::Critical => "badge crit",
                    RiskSeverity::High => "badge high",
                    RiskSeverity::Medium => "badge med",
                };
                badges.push_str(&format!(
                    "<span class=\"{cls}\" title=\"{}\">{}</span> ",
                    html_escape(&w.message),
                    html_escape(&w.code)
                ));
            }
            let bcc_row = if item.payload.bcc.is_empty() {
                String::new()
            } else {
                format!(
                    "<div class=\"meta-row danger\"><strong>BCC:</strong> {}</div>",
                    html_escape(&item.payload.bcc.join(", "))
                )
            };
            let actions_html = if item.status == "pending" {
                format!(
                    r#"<div class="actions">
                        <form method="POST" action="/outbox/{id}/approve">
                            <input type="hidden" name="token" value="{tok}">
                            <input type="hidden" name="digest" value="{dig}">
                            <button type="submit" class="btn approve">Approve &amp; Seal Digest</button>
                        </form>
                        <form method="POST" action="/outbox/{id}/reject">
                            <input type="hidden" name="token" value="{tok}">
                            <button type="submit" class="btn reject">Reject</button>
                        </form>
                    </div>"#,
                    id = html_escape(&item.id),
                    tok = html_escape(&state.token),
                    dig = html_escape(&item.sha256_digest),
                )
            } else {
                format!(
                    "<div class=\"status-pill\">Status: <strong>{}</strong></div>",
                    html_escape(&item.status)
                )
            };

            let srcdoc = html_escape(&format!(
                "<!doctype html><html><body style='font-family:system-ui,sans-serif;color:#e2e8f0;background:#0f172a;margin:12px;'>{}</body></html>",
                item.safe_preview_html
            ));

            outbox_cards.push_str(&format!(
                r#"<div class="card">
                    <div class="card-head">
                        <div><strong>{id}</strong> &middot; <span class="tag">{kind}</span> &middot; <span class="tag">{status}</span></div>
                        <div class="digest">SHA-256: <code>{digest}</code></div>
                    </div>
                    <div class="meta-row"><strong>From:</strong> {from} &rarr; <strong>To:</strong> {to}</div>
                    {bcc_row}
                    <div class="meta-row"><strong>Subject:</strong> {subject}</div>
                    <div class="badges">{badges}</div>
                    <iframe class="preview" sandbox="" srcdoc="{srcdoc}"></iframe>
                    {actions_html}
                </div>"#,
                id = html_escape(&item.id),
                kind = html_escape(&item.kind),
                status = html_escape(&item.status),
                digest = html_escape(&item.sha256_digest),
                from = html_escape(&item.payload.from),
                to = html_escape(&item.payload.to.join(", ")),
                bcc_row = bcc_row,
                subject = html_escape(&item.payload.subject),
                badges = badges,
                srcdoc = srcdoc,
                actions_html = actions_html,
            ));
        }
    }

    let mut firewall_rows = String::new();
    for m in &mail_alerts {
        for a in &m.alerts {
            firewall_rows.push_str(&format!(
                "<tr><td>Email</td><td>{}</td><td><span class=\"badge crit\">{:?}</span> ({})</td><td>{}</td></tr>",
                html_escape(&m.subject),
                a.kind,
                a.count,
                html_escape(&a.note)
            ));
        }
    }
    for e in &cal_alerts {
        for a in &e.alerts {
            firewall_rows.push_str(&format!(
                "<tr><td>Calendar</td><td>{}</td><td><span class=\"badge high\">{:?}</span> ({})</td><td>{}</td></tr>",
                html_escape(&e.summary),
                a.kind,
                a.count,
                html_escape(&a.note)
            ));
        }
    }
    if firewall_rows.is_empty() {
        firewall_rows.push_str(
            "<tr><td colspan=\"4\" class=\"muted\">No sanitization alerts recorded.</td></tr>",
        );
    }

    let mut undo_rows = String::new();
    for u in &undos {
        let btn = if u.undone_at.is_none() {
            format!(
                "<form method=\"POST\" action=\"/undo/{tx}\"><input type=\"hidden\" name=\"token\" value=\"{tok}\"><button type=\"submit\" class=\"btn small\">Undo</button></form>",
                tx = html_escape(&u.tx_id),
                tok = html_escape(&state.token)
            )
        } else {
            "<span class=\"muted\">Undone</span>".to_string()
        };
        undo_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&u.tx_id),
            html_escape(&u.action),
            html_escape(&u.target_id),
            btn
        ));
    }
    if undo_rows.is_empty() {
        undo_rows
            .push_str("<tr><td colspan=\"4\" class=\"muted\">No organize mutations yet.</td></tr>");
    }

    let mut audit_rows = String::new();
    for a in &audits {
        audit_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><span class=\"tag\">{}</span></td><td>{}</td><td><code>{}</code></td></tr>",
            html_escape(&a.ts),
            html_escape(&a.actor),
            html_escape(&a.ring),
            html_escape(&a.action),
            html_escape(&a.target),
        ));
    }
    if audit_rows.is_empty() {
        audit_rows
            .push_str("<tr><td colspan=\"5\" class=\"muted\">No audit entries yet.</td></tr>");
    }

    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>wardbox — Localhost HITL Approval Console</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ margin:0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background:#0b1120; color:#e2e8f0; line-height:1.5; }}
  header {{ background:#0f172a; border-bottom:1px solid #1e293b; padding:18px 28px; display:flex; justify-content:space-between; align-items:center; }}
  header h1 {{ margin:0; font-size:1.25rem; letter-spacing:0.02em; }}
  .sub {{ color:#94a3b8; font-size:0.85rem; }}
  main {{ max-width:1180px; margin:24px auto; padding:0 24px 48px; }}
  .banner {{ background:#064e3b; border:1px solid #10b981; padding:10px 14px; border-radius:8px; margin-bottom:18px; }}
  .metrics {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:24px; }}
  .metric {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:14px 16px; }}
  .metric .k {{ font-size:0.75rem; text-transform:uppercase; color:#94a3b8; letter-spacing:0.05em; }}
  .metric .v {{ font-size:1.5rem; font-weight:700; margin-top:4px; color:#f8fafc; }}
  h2 {{ font-size:1.05rem; margin:26px 0 12px; color:#cbd5e1; border-bottom:1px solid #1e293b; padding-bottom:6px; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:10px; padding:16px; margin-bottom:16px; }}
  .card-head {{ display:flex; justify-content:space-between; flex-wrap:wrap; gap:8px; margin-bottom:10px; }}
  .digest code {{ font-size:0.75rem; color:#38bdf8; word-break:break-all; }}
  .meta-row {{ font-size:0.9rem; margin:4px 0; }}
  .meta-row.danger {{ color:#fca5a5; }}
  .badges {{ margin:10px 0; display:flex; flex-wrap:wrap; gap:6px; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:600; }}
  .badge.crit {{ background:#7f1d1d; color:#fecaca; border:1px solid #ef4444; }}
  .badge.high {{ background:#78350f; color:#fde68a; border:1px solid #f59e0b; }}
  .badge.med {{ background:#1e3a8a; color:#bfdbfe; border:1px solid #3b82f6; }}
  .tag {{ background:#1e293b; color:#cbd5e1; padding:2px 8px; border-radius:6px; font-size:0.78rem; }}
  iframe.preview {{ width:100%; height:150px; border:1px solid #334155; border-radius:8px; background:#0f172a; margin:10px 0; }}
  .actions {{ display:flex; gap:10px; margin-top:8px; }}
  .btn {{ cursor:pointer; border:none; border-radius:6px; padding:8px 14px; font-weight:600; font-size:0.85rem; }}
  .btn.approve {{ background:#059669; color:#ecfdf5; }}
  .btn.reject {{ background:#dc2626; color:#fef2f2; }}
  .btn.small {{ background:#334155; color:#f8fafc; padding:4px 10px; font-size:0.78rem; }}
  table {{ width:100%; border-collapse:collapse; background:#111827; border:1px solid #1f2937; border-radius:10px; overflow:hidden; font-size:0.85rem; }}
  th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid #1e293b; }}
  th {{ background:#0f172a; color:#94a3b8; font-weight:600; }}
  .muted {{ color:#64748b; }}
  .grid-2 {{ display:grid; grid-template-columns:1fr 1fr; gap:16px; }}
  @media (max-width: 900px) {{ .grid-2 {{ grid-template-columns:1fr; }} }}
</style>
</head>
<body>
<header>
  <div>
    <h1>wardbox HITL Approval Console</h1>
    <div class="sub">127.0.0.1 ephemeral session &middot; strict CSP &middot; zero external assets &middot; sandboxed previews</div>
  </div>
  <div class="tag">Active Ring: {ring}</div>
</header>
<main>
  {flash_banner}
  <section class="metrics">
    <div class="metric"><div class="k">Local Messages</div><div class="v">{messages}</div></div>
    <div class="metric"><div class="k">Calendar Events</div><div class="v">{events}</div></div>
    <div class="metric"><div class="k">Firewall Alerts Caught</div><div class="v">{alerts}</div></div>
    <div class="metric"><div class="k">Pending Outbox</div><div class="v">{pending}</div></div>
    <div class="metric"><div class="k">Active Ring</div><div class="v">{ring}</div></div>
    <div class="metric"><div class="k">MCP Schema Size</div><div class="v">{mcp_kb:.2} KB</div></div>
  </section>

  <h2>Pending Outbox Queue (SHA-256 Sealed)</h2>
  {outbox_cards}

  <h2>Sanitization Firewall Alerts</h2>
  <table>
    <thead><tr><th>Source</th><th>Subject / Summary</th><th>Alert Kind</th><th>Details</th></tr></thead>
    <tbody>{firewall_rows}</tbody>
  </table>

  <div class="grid-2">
    <div>
      <h2>Undo Journal (Reversible Organize)</h2>
      <table>
        <thead><tr><th>Tx ID</th><th>Action</th><th>Target</th><th>Rollback</th></tr></thead>
        <tbody>{undo_rows}</tbody>
      </table>
    </div>
    <div>
      <h2>Recent Audit Log</h2>
      <table>
        <thead><tr><th>Timestamp</th><th>Actor</th><th>Ring</th><th>Action</th><th>Target</th></tr></thead>
        <tbody>{audit_rows}</tbody>
      </table>
    </div>
  </div>
</main>
</body>
</html>"#,
        ring = html_escape(state.ring.as_str()),
        flash_banner = flash_banner,
        messages = stats.messages,
        events = stats.calendar_events,
        alerts = stats.sanitization_alerts,
        pending = stats.pending_outbox,
        mcp_kb = mcp_bytes as f64 / 1024.0,
        outbox_cards = outbox_cards,
        firewall_rows = firewall_rows,
        undo_rows = undo_rows,
        audit_rows = audit_rows,
    );

    (StatusCode::OK, Html(html)).into_response()
}

async fn handle_approve(
    State(state): State<WebState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Form(form): Form<OutboxDecisionForm>,
) -> Response {
    if !check_token(&state.token, Some(&form.token), &headers) {
        return (StatusCode::UNAUTHORIZED, "Invalid CSRF token").into_response();
    }
    match state.store.approve_outbox(
        &id,
        form.digest.as_deref(),
        form.note.as_deref(),
        "human-web",
    ) {
        Ok(_) => {
            Redirect::to(&format!("/?token={}&msg=approved-{}", state.token, id)).into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Html(format!(
                "<p>Approval rejected: {}</p>",
                html_escape(&err.to_string())
            )),
        )
            .into_response(),
    }
}

async fn handle_reject(
    State(state): State<WebState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Form(form): Form<OutboxDecisionForm>,
) -> Response {
    if !check_token(&state.token, Some(&form.token), &headers) {
        return (StatusCode::UNAUTHORIZED, "Invalid CSRF token").into_response();
    }
    match state
        .store
        .reject_outbox(&id, form.note.as_deref(), "human-web")
    {
        Ok(_) => {
            Redirect::to(&format!("/?token={}&msg=rejected-{}", state.token, id)).into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Html(format!(
                "<p>Rejection failed: {}</p>",
                html_escape(&err.to_string())
            )),
        )
            .into_response(),
    }
}

async fn handle_undo(
    State(state): State<WebState>,
    AxumPath(tx_id): AxumPath<String>,
    headers: HeaderMap,
    Form(form): Form<UndoForm>,
) -> Response {
    if !check_token(&state.token, Some(&form.token), &headers) {
        return (StatusCode::UNAUTHORIZED, "Invalid CSRF token").into_response();
    }
    match state.store.undo(&tx_id, "human-web") {
        Ok(_) => {
            Redirect::to(&format!("/?token={}&msg=undone-{}", state.token, tx_id)).into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Html(format!(
                "<p>Undo failed: {}</p>",
                html_escape(&err.to_string())
            )),
        )
            .into_response(),
    }
}

/// Starts the ephemeral localhost-only (`127.0.0.1`) HITL Approval Console.
pub async fn serve_web(store: Arc<Store>, port: u16, ring: CapabilityRing) -> Result<()> {
    let token = generate_bearer_token();
    let router = build_web_router(store, token.clone(), ring);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind localhost web console on {addr}"))?;
    let actual = listener.local_addr()?;
    println!("wardbox HITL Approval Console running (127.0.0.1 only):");
    println!("  http://{actual}/?token={token}");
    println!("Press Ctrl+C to stop.");

    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
