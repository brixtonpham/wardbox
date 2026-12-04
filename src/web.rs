#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::{Form, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use chrono::{Duration, TimeZone, Utc};
use serde::Deserialize;

use crate::calendar::{compute_free_busy, expand_events};
use crate::mcp::{McpServer, constant_time_eq, generate_bearer_token};
use crate::policy::{CapabilityRing, RiskSeverity};
use crate::sanitize::{AlertKind, html_escape};
use crate::store::{MessageRecord, Store, StoreStats};

pub const STRICT_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; frame-src 'self'";
const GOOGLE_MCP_SCHEMA_BYTES: usize = 564_224; // 551 KB reference baseline

#[derive(Clone)]
struct WebState {
    store: Arc<Store>,
    token: String,
    ring: CapabilityRing,
}

#[derive(Deserialize, Default)]
struct DashboardQuery {
    token: Option<String>,
    view: Option<String>,
    status: Option<String>,
    filter: Option<String>,
    q: Option<String>,
    id: Option<String>,
    theme: Option<String>,
    msg: Option<String>,
    undo_tx: Option<String>,
}

#[derive(Deserialize)]
struct OutboxDecisionForm {
    token: String,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    theme: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
struct UndoForm {
    token: String,
    #[serde(default)]
    view: Option<String>,
    #[serde(default)]
    theme: Option<String>,
    #[serde(default)]
    id: Option<String>,
}

#[derive(Deserialize)]
struct InboxArchiveForm {
    token: String,
    #[serde(default)]
    theme: Option<String>,
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    q: Option<String>,
}

#[derive(Deserialize)]
struct InboxTagForm {
    token: String,
    tag: String,
    #[serde(default)]
    theme: Option<String>,
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    q: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    Outbox,
    Inbox,
    Calendar,
    Firewall,
    Mcp,
}

impl ActiveView {
    fn from_param(raw: Option<&str>, has_query: bool) -> Self {
        match raw.map(str::trim) {
            Some("inbox") => Self::Inbox,
            Some("calendar") => Self::Calendar,
            Some("firewall") => Self::Firewall,
            Some("mcp") => Self::Mcp,
            Some("outbox") => Self::Outbox,
            _ if has_query => Self::Inbox,
            _ => Self::Outbox,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Outbox => "outbox",
            Self::Inbox => "inbox",
            Self::Calendar => "calendar",
            Self::Firewall => "firewall",
            Self::Mcp => "mcp",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Theme {
    Light,
    Dark,
}

impl Theme {
    fn from_param(raw: Option<&str>) -> Self {
        if raw.is_some_and(|t| t.eq_ignore_ascii_case("dark")) {
            Self::Dark
        } else {
            Self::Light
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    fn toggled(self) -> Self {
        match self {
            Self::Light => Self::Dark,
            Self::Dark => Self::Light,
        }
    }
}

struct NavCtx<'a> {
    token: &'a str,
    view: ActiveView,
    theme: Theme,
    status: &'a str,
    filter: &'a str,
    q: &'a str,
    selected_id: Option<&'a str>,
}

impl<'a> NavCtx<'a> {
    fn url_for_view(&self, target: ActiveView) -> String {
        format!(
            "/?token={}&view={}&theme={}",
            url_encode(self.token),
            target.as_str(),
            self.theme.as_str()
        )
    }

    fn url_for_theme_toggle(&self) -> String {
        let mut url = format!(
            "/?token={}&view={}&theme={}",
            url_encode(self.token),
            self.view.as_str(),
            self.theme.toggled().as_str()
        );
        if self.view == ActiveView::Outbox && self.status != "all" {
            let _ = write!(url, "&status={}", url_encode(self.status));
        }
        if self.view == ActiveView::Inbox {
            if self.filter != "all" {
                let _ = write!(url, "&filter={}", url_encode(self.filter));
            }
            if !self.q.is_empty() {
                let _ = write!(url, "&q={}", url_encode(self.q));
            }
            if let Some(id) = self.selected_id {
                let _ = write!(url, "&id={}", url_encode(id));
            }
        }
        url
    }

    fn url_for_outbox_status(&self, status: &str) -> String {
        format!(
            "/?token={}&view=outbox&status={}&theme={}",
            url_encode(self.token),
            url_encode(status),
            self.theme.as_str()
        )
    }

    fn url_for_inbox(&self, filter: &str, q: &str, id: Option<&str>) -> String {
        let mut url = format!(
            "/?token={}&view=inbox&filter={}&theme={}",
            url_encode(self.token),
            url_encode(filter),
            self.theme.as_str()
        );
        if !q.is_empty() {
            let _ = write!(url, "&q={}", url_encode(q));
        }
        if let Some(msg_id) = id {
            let _ = write!(url, "&id={}", url_encode(msg_id));
        }
        url
    }
}

pub fn build_web_router(store: Arc<Store>, token: String, ring: CapabilityRing) -> Router {
    let state = WebState { store, token, ring };
    Router::new()
        .route("/", get(handle_dashboard))
        .route("/outbox/{id}/approve", post(handle_approve))
        .route("/outbox/{id}/reject", post(handle_reject))
        .route("/undo/{tx_id}", post(handle_undo))
        .route("/inbox/{id}/archive", post(handle_archive))
        .route("/inbox/{id}/tag", post(handle_tag))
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

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn iframe_srcdoc(inner_html: &str, theme: Theme) -> String {
    let (bg, fg, rule, link) = match theme {
        Theme::Light => ("#FFFFFF", "#15110C", "rgba(5, 54, 89, 0.14)", "#0064E0"),
        Theme::Dark => ("#17171A", "#EBEDF0", "rgba(255, 255, 255, 0.16)", "#52A8FF"),
    };
    let doc = format!(
        "<!doctype html><html><head><meta charset='utf-8'><style>\
         body{{margin:0;padding:18px 20px;font-family:'Figtree',-apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif;\
         font-size:14px;line-height:1.65;color:{fg};background:{bg};word-wrap:break-word;-webkit-font-smoothing:antialiased;}}\
         p{{margin:0 0 10px;}}p:last-child{{margin-bottom:0;}}a{{color:{link};text-decoration:none;}}a:hover{{text-decoration:underline;}}\
         pre,code{{font-family:'SF Mono',ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;}}\
         blockquote{{margin:10px 0;padding-left:14px;border-left:2px solid {rule};opacity:.85;}}\
         </style></head><body>{inner_html}</body></html>"
    );
    html_escape(&doc)
}

// Crisp 16px Lucide-style inline SVGs (zero external icons, zero emojis)
const ICON_LOGO: &str = r##"<svg width="24" height="24" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="6" fill="#0064E0"/><path d="M12 6.2L17 8.4V12.2C17 15.2 14.9 17.6 12 18.5C9.1 17.6 7 15.2 7 12.2V8.4L12 6.2Z" stroke="#FFFFFF" stroke-width="1.75" stroke-linejoin="round"/><path d="M9.75 12.25L11.25 13.75L14.5 10.5" stroke="#FFFFFF" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;
const ICON_OUTBOX: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 2L11 13"/><path d="M22 2L15 22L11 13L2 9L22 2Z"/></svg>"#;
const ICON_INBOX: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="M22 7L13.03 12.7a1.94 1.94 0 0 1-2.06 0L2 7"/></svg>"#;
const ICON_CALENDAR: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="18" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/></svg>"#;
const ICON_SHIELD: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4M12 16h.01"/></svg>"#;
const ICON_MCP: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>"#;
const ICON_SEARCH: &str = r#"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="M21 21l-4.35-4.35"/></svg>"#;
const ICON_MOON: &str = r#"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>"#;
const ICON_SUN: &str = r#"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>"#;
const ICON_CHECK: &str = r#"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>"#;
const ICON_X: &str = r#"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6L6 18M6 6l12 12"/></svg>"#;
const ICON_ARCHIVE: &str = r#"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="3" width="20" height="5" rx="1"/><path d="M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/></svg>"#;
const ICON_TAG: &str = r#"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"/><line x1="7" y1="7" x2="7.01" y2="7"/></svg>"#;
const ICON_UNDO: &str = r#"<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7v6h6"/><path d="M21 17a9 9 0 0 0-9-9 9 9 0 0 0-6 2.3L3 13"/></svg>"#;
const ICON_CLOCK: &str = r#"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>"#;

async fn handle_dashboard(
    State(state): State<WebState>,
    Query(q): Query<DashboardQuery>,
    headers: HeaderMap,
) -> Response {
    if !check_token(&state.token, q.token.as_deref(), &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Html(
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
                 <title>401 Unauthorized — wardbox</title></head>\
                 <body style=\"font-family:-apple-system,system-ui,sans-serif;padding:48px;color:#0D0F12;\">\
                 <h1>401 Unauthorized</h1>\
                 <p>Missing or invalid ephemeral wardbox token.</p></body></html>",
            ),
        )
            .into_response();
    }

    let stats = match state.store.stats().await {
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

    let query_text = q.q.as_deref().unwrap_or("").trim();
    let view = ActiveView::from_param(q.view.as_deref(), !query_text.is_empty());
    let theme = Theme::from_param(q.theme.as_deref());
    let status_filter = match q.status.as_deref() {
        Some("pending") => "pending",
        Some("approved") => "approved",
        Some("dispatched") => "dispatched",
        Some("rejected") => "rejected",
        _ => "all",
    };
    let inbox_filter = match q.filter.as_deref() {
        Some("alerts") => "alerts",
        Some("archived") => "archived",
        _ => "all",
    };

    let nav = NavCtx {
        token: &state.token,
        view,
        theme,
        status: status_filter,
        filter: inbox_filter,
        q: query_text,
        selected_id: q.id.as_deref(),
    };

    let mcp_bytes = McpServer::tools_list_json_bytes(state.ring);
    let view_body = match view {
        ActiveView::Outbox => render_outbox_view(&state, &nav, &stats, mcp_bytes).await,
        ActiveView::Inbox => render_inbox_view(&state, &nav).await,
        ActiveView::Calendar => render_calendar_view(&state).await,
        ActiveView::Firewall => render_firewall_view(&state, &nav).await,
        ActiveView::Mcp => render_mcp_view(&state),
    };

    let flash_banner = render_flash_banner(
        q.msg.as_deref(),
        q.undo_tx.as_deref(),
        &nav,
        q.id.as_deref(),
    );

    let html = render_shell(&state, &nav, &stats, mcp_bytes, &flash_banner, &view_body);
    (StatusCode::OK, Html(html)).into_response()
}

fn render_flash_banner(
    msg: Option<&str>,
    undo_tx: Option<&str>,
    nav: &NavCtx<'_>,
    selected_id: Option<&str>,
) -> String {
    let Some(message) = msg.filter(|s| !s.trim().is_empty()) else {
        return String::new();
    };
    let undo_btn = undo_tx
        .filter(|s| !s.trim().is_empty())
        .map(|tx| {
            let id_input = selected_id
                .map(|id| format!(r#"<input type="hidden" name="id" value="{}">"#, html_escape(id)))
                .unwrap_or_default();
            format!(
                r#"<form method="POST" action="/undo/{tx}" class="inline-form">
                    <input type="hidden" name="token" value="{tok}">
                    <input type="hidden" name="view" value="{view}">
                    <input type="hidden" name="theme" value="{theme}">
                    {id_input}
                    <button type="submit" class="btn btn-secondary btn-sm">{icon}<span>Undo</span></button>
                </form>"#,
                tx = html_escape(tx),
                tok = html_escape(nav.token),
                view = nav.view.as_str(),
                theme = nav.theme.as_str(),
                id_input = id_input,
                icon = ICON_UNDO,
            )
        })
        .unwrap_or_default();

    let display = if message.starts_with("approved-") {
        "Approved &amp; ready to send".to_string()
    } else if message.starts_with("rejected-") {
        "Blocked &amp; deleted safely".to_string()
    } else {
        format!(
            "Action completed: <strong>{}</strong>",
            html_escape(message)
        )
    };

    format!(
        r#"<div class="toast" role="status">
            <div class="toast-msg">{check}<span><strong>{display}</strong></span></div>
            {undo_btn}
        </div>"#,
        check = ICON_CHECK,
        undo_btn = undo_btn,
    )
}

fn human_warning_label(code: &str) -> &'static str {
    match code {
        "SECRET_LEAK_DETECTED" => "API key or secret found inside email",
        "BCC_EXFIL_RISK" => "Hidden Bcc recipient detected",
        "UNKNOWN_RECIPIENT" => "First-time recipient — double-check address",
        "QUERY_URL_EXFIL" => "Suspicious link with hidden data parameters",
        _ => "Safety check flagged this draft",
    }
}

fn human_alert_label(kind: &AlertKind) -> &'static str {
    match kind {
        AlertKind::HiddenCss => "Hidden invisible text",
        AlertKind::InvisibleUnicode => "Invisible Unicode command",
        AlertKind::MarkdownImageExfil => "Hidden data-stealing image link",
        AlertKind::TrackingPixel => "Hidden tracking pixel",
        AlertKind::BoundarySpoofAttempt => "Fake AI system instruction",
        AlertKind::UntrustedExternalInvite => "Unverified external calendar invite",
    }
}

fn human_action_kind(kind: &str) -> &'static str {
    match kind {
        "reply_email" => "Email Reply",
        "send_email" => "New Email",
        "calendar_invite" => "Calendar Invite",
        "calendar_rsvp" => "Calendar RSVP",
        _ => "Outbound Draft",
    }
}

fn is_personal_calendar(cal_id: &str) -> bool {
    let lower = cal_id.to_lowercase();
    lower.contains("personal")
        || lower.contains("home")
        || lower.contains("icloud")
        || lower.contains("apple")
        || lower.contains("family")
}

async fn render_outbox_view(
    state: &WebState,
    nav: &NavCtx<'_>,
    stats: &StoreStats,
    mcp_bytes: usize,
) -> String {
    let all_outbox = state.store.list_outbox(None).await.unwrap_or_default();
    let total_count = all_outbox.len();
    let pending_count = all_outbox.iter().filter(|i| i.status == "pending").count();
    let approved_count = all_outbox.iter().filter(|i| i.status == "approved").count();
    let dispatched_count = all_outbox
        .iter()
        .filter(|i| i.status == "dispatched")
        .count();
    let rejected_count = all_outbox.iter().filter(|i| i.status == "rejected").count();

    let filtered: Vec<_> = all_outbox
        .iter()
        .filter(|item| nav.status == "all" || item.status == nav.status)
        .collect();

    let mut filter_pills = String::new();
    for (key, label, count) in [
        ("all", "All", total_count),
        ("pending", "Pending", pending_count),
        ("approved", "Approved", approved_count),
        ("dispatched", "Dispatched", dispatched_count),
        ("rejected", "Rejected", rejected_count),
    ] {
        let active = if nav.status == key {
            " pill-active"
        } else {
            ""
        };
        let _ = write!(
            filter_pills,
            r#"<a class="filter-pill{active}" href="{href}">{label} <span class="tab-num">{count}</span></a>"#,
            href = html_escape(&nav.url_for_outbox_status(key)),
        );
    }

    let mut cards = String::new();
    if filtered.is_empty() {
        cards.push_str(
            r#"<div class="empty-well">
                <p class="empty-title">No outbox actions match this filter.</p>
                <p class="muted">Outbound actions staged by MCP agents appear here with SHA-256 payload digests for human sign-off.</p>
            </div>"#,
        );
    } else {
        for item in filtered {
            let status_badge = match item.status.as_str() {
                "pending" => r#"<span class="badge badge-high">Waiting for your OK</span>"#,
                "approved" => r#"<span class="badge badge-safe">Approved</span>"#,
                "dispatched" => r#"<span class="badge badge-dispatched">Sent</span>"#,
                "rejected" => r#"<span class="badge badge-crit">Blocked</span>"#,
                _ => r#"<span class="badge badge-neutral">Unknown</span>"#,
            };

            let mut warning_badges = String::new();
            let mut warning_reasons = String::new();
            for w in &item.warnings {
                let cls = match w.severity {
                    RiskSeverity::Critical => "badge badge-crit",
                    RiskSeverity::High => "badge badge-high",
                    RiskSeverity::Medium => "badge badge-info",
                };
                let label = human_warning_label(&w.code);
                let _ = write!(
                    warning_badges,
                    r#"<span class="{cls}" title="{code}">{label}</span>"#,
                    code = html_escape(&w.code),
                );
                let _ = write!(
                    warning_reasons,
                    r#"<li><strong>{label}</strong> <span class="muted">({code})</span>: {msg}</li>"#,
                    code = html_escape(&w.code),
                    msg = html_escape(&w.message)
                );
            }

            let warnings_block = if item.warnings.is_empty() {
                String::new()
            } else {
                format!(
                    r#"<div class="well-warning">
                        <div class="badge-row">{warning_badges}</div>
                        <ul class="reason-list">{warning_reasons}</ul>
                    </div>"#
                )
            };

            let cc_row = if item.payload.cc.is_empty() {
                String::new()
            } else {
                format!(
                    r#"<div class="meta-pair"><dt>CC</dt><dd>{}</dd></div>"#,
                    html_escape(&item.payload.cc.join(", "))
                )
            };

            let bcc_row = if item.payload.bcc.is_empty() {
                String::new()
            } else {
                format!(
                    r#"<div class="meta-pair"><dt>BCC</dt><dd class="ink-danger">{}</dd></div>"#,
                    html_escape(&item.payload.bcc.join(", "))
                )
            };

            let short_digest = if item.sha256_digest.len() > 20 {
                format!("{}...", &item.sha256_digest[..20])
            } else {
                item.sha256_digest.clone()
            };

            let actions_html = if item.status == "pending" {
                format!(
                    r#"<div class="action-bar">
                        <form method="POST" action="/outbox/{id}/approve" class="inline-form">
                            <input type="hidden" name="token" value="{tok}">
                            <input type="hidden" name="digest" value="{dig}">
                            <input type="hidden" name="theme" value="{theme}">
                            <input type="hidden" name="status" value="{st}">
                            <button type="submit" class="btn btn-primary">{check}<span>Approve &amp; Send</span></button>
                        </form>
                        <form method="POST" action="/outbox/{id}/reject" class="inline-form">
                            <input type="hidden" name="token" value="{tok}">
                            <input type="hidden" name="theme" value="{theme}">
                            <input type="hidden" name="status" value="{st}">
                            <button type="submit" class="btn btn-danger">{x}<span>Block &amp; Delete</span></button>
                        </form>
                    </div>"#,
                    id = html_escape(&item.id),
                    tok = html_escape(nav.token),
                    dig = html_escape(&item.sha256_digest),
                    theme = nav.theme.as_str(),
                    st = html_escape(nav.status),
                    check = ICON_CHECK,
                    x = ICON_X,
                )
            } else {
                let decided = item
                    .decided_at
                    .as_deref()
                    .map(|ts| format!(r#"<span class="muted tab-num">{}</span>"#, html_escape(ts)))
                    .unwrap_or_default();
                let approver = item
                    .approved_by
                    .as_deref()
                    .filter(|a| !a.is_empty())
                    .map(|a| {
                        format!(
                            r#"<span class="muted">&middot; by {}</span>"#,
                            html_escape(a)
                        )
                    })
                    .unwrap_or_default();
                let note = item
                    .decision_note
                    .as_deref()
                    .filter(|n| !n.is_empty())
                    .map(|n| format!(r#"<span class="muted">&middot; {}</span>"#, html_escape(n)))
                    .unwrap_or_default();
                let human_st = match item.status.as_str() {
                    "approved" => "Approved",
                    "dispatched" => "Sent",
                    "rejected" => "Blocked",
                    other => other,
                };
                format!(
                    r#"<div class="decision-foot">Status: <strong>{}</strong> {approver} {decided} {note}</div>"#,
                    html_escape(human_st)
                )
            };

            let srcdoc = iframe_srcdoc(&item.safe_preview_html, nav.theme);

            let _ = write!(
                cards,
                r#"<article class="card">
                    <div class="card-head">
                        <div class="card-id-group">
                            <span class="badge badge-neutral">{kind_label}</span>
                            {status_badge}
                            <span class="muted">Drafted by your AI</span>
                        </div>
                    </div>
                    <dl class="meta-grid">
                        <div class="meta-pair"><dt>From</dt><dd>{from}</dd></div>
                        <div class="meta-pair"><dt>To</dt><dd>{to}</dd></div>
                        {cc_row}
                        {bcc_row}
                        <div class="meta-pair meta-span"><dt>Subject</dt><dd class="subject-val">{subject}</dd></div>
                    </dl>
                    {warnings_block}
                    <div class="preview-well">
                        <iframe class="preview-frame" sandbox="" srcdoc="{srcdoc}"></iframe>
                    </div>
                    {actions_html}
                    <details class="card-tech">
                        <summary>Verified fingerprint &amp; ID</summary>
                        <div class="card-tech-body tab-num">ID: <code>{id}</code> &middot; SHA-256: <code title="{full_digest}">{short_digest}</code></div>
                    </details>
                </article>"#,
                kind_label = human_action_kind(&item.kind),
                id = html_escape(&item.id),
                full_digest = html_escape(&item.sha256_digest),
                short_digest = html_escape(&short_digest),
                from = html_escape(&item.payload.from),
                to = html_escape(&item.payload.to.join(", ")),
                subject = html_escape(&item.payload.subject),
            );
        }
    }

    // Compact recent sanitization alerts preview with link to Firewall tab
    let mail_alerts = state
        .store
        .list_messages_with_alerts(5)
        .await
        .unwrap_or_default();
    let cal_alerts: Vec<_> = state
        .store
        .list_calendar_events()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|e| !e.alerts.is_empty())
        .take(3)
        .collect();

    let mut alert_rows = String::new();
    let mut shown = 0usize;
    for m in &mail_alerts {
        for a in &m.alerts {
            if shown >= 5 {
                break;
            }
            let _ = write!(
                alert_rows,
                r#"<tr><td>Email</td><td class="cell-strong">{}</td><td><span class="badge badge-crit">{:?}</span> <span class="tab-num muted">×{}</span></td><td class="muted">{}</td></tr>"#,
                html_escape(&m.subject),
                a.kind,
                a.count,
                html_escape(&a.note),
            );
            shown += 1;
        }
    }
    for e in &cal_alerts {
        for a in &e.alerts {
            if shown >= 6 {
                break;
            }
            let _ = write!(
                alert_rows,
                r#"<tr><td>Calendar</td><td class="cell-strong">{}</td><td><span class="badge badge-high">{:?}</span> <span class="tab-num muted">×{}</span></td><td class="muted">{}</td></tr>"#,
                html_escape(&e.summary),
                a.kind,
                a.count,
                html_escape(&a.note),
            );
            shown += 1;
        }
    }
    if alert_rows.is_empty() {
        alert_rows.push_str(
            r#"<tr><td colspan="4" class="muted">No sanitization alerts recorded.</td></tr>"#,
        );
    }

    let _ = mcp_bytes;
    format!(
        r#"<div class="page-head">
            <div>
                <h1>Waiting to Send</h1>
                <p class="page-sub">Your AI drafts emails and invites &mdash; nothing leaves your computer until you click Approve &amp; Send.</p>
            </div>
        </div>

        <section class="telemetry-strip telemetry-3" aria-label="Workspace summary">
            <div class="telemetry-cell">
                <span class="telemetry-k">Waiting for OK</span>
                <span class="telemetry-v tab-num">{pending}</span>
            </div>
            <div class="telemetry-cell">
                <span class="telemetry-k">Hidden Traps Blocked</span>
                <span class="telemetry-v tab-num">{alerts}</span>
            </div>
            <div class="telemetry-cell">
                <span class="telemetry-k">Saved Emails</span>
                <span class="telemetry-v tab-num">{messages}</span>
            </div>
        </section>

        <div class="filter-bar" role="navigation" aria-label="Draft status filter">
            {filter_pills}
        </div>

        <section class="stack">
            {cards}
        </section>

        <section class="section-block">
            <div class="section-head">
                <h2>Recently Blocked Email Traps</h2>
                <a class="btn btn-ghost btn-sm" href="{firewall_href}">View all in Blocked Traps &rarr;</a>
            </div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Source</th><th>Subject</th><th>Trap Found</th><th>What wardbox did</th></tr></thead>
                    <tbody>{alert_rows}</tbody>
                </table>
            </div>
        </section>"#,
        pending = stats.pending_outbox,
        alerts = stats.sanitization_alerts,
        messages = stats.messages,
        firewall_href = html_escape(&nav.url_for_view(ActiveView::Firewall)),
    )
}

async fn render_inbox_view(state: &WebState, nav: &NavCtx<'_>) -> String {
    let all_messages = state
        .store
        .list_recent_messages(200)
        .await
        .unwrap_or_default();
    let flagged_count = all_messages.iter().filter(|m| !m.alerts.is_empty()).count();
    let archived_count = all_messages.iter().filter(|m| m.is_archived).count();

    let mut filter_pills = String::new();
    for (key, label, count) in [
        ("all", "All Mail", all_messages.len()),
        ("alerts", "Firewall Flagged", flagged_count),
        ("archived", "Archived", archived_count),
    ] {
        let active = if nav.q.is_empty() && nav.filter == key {
            " pill-active"
        } else {
            ""
        };
        let _ = write!(
            filter_pills,
            r#"<a class="filter-pill{active}" href="{href}">{label} <span class="tab-num">{count}</span></a>"#,
            href = html_escape(&nav.url_for_inbox(key, "", None)),
        );
    }

    struct ListRow {
        id: String,
        sender: String,
        subject: String,
        date_iso: String,
        snippet: String,
        tags: Vec<String>,
        alert_count: usize,
        is_archived: bool,
    }

    let (rows, search_bar_html): (Vec<ListRow>, String) = if !nav.q.is_empty() {
        let started = Instant::now();
        let hits = state
            .store
            .search_messages(nav.q, 50)
            .await
            .unwrap_or_default();
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let hit_count = hits.len();

        let mapped = hits
            .into_iter()
            .map(|h| {
                let is_archived = all_messages
                    .iter()
                    .find(|m| m.id == h.id)
                    .is_some_and(|m| m.is_archived);
                ListRow {
                    id: h.id,
                    sender: h.sender,
                    subject: h.subject,
                    date_iso: h.date_iso,
                    snippet: h.snippet,
                    tags: h.tags,
                    alert_count: h.alert_count,
                    is_archived,
                }
            })
            .collect();

        let bar = format!(
            r#"<div class="search-status">
                <span>Turso FTS BM25 results for <strong>&ldquo;{q}&rdquo;</strong> &middot; <span class="tab-num">{hit_count}</span> hit(s) in <strong class="tab-num">{elapsed_ms:.2} ms</strong></span>
                <a class="btn btn-ghost btn-sm" href="{clear_href}">Clear search</a>
            </div>"#,
            q = html_escape(nav.q),
            clear_href = html_escape(&nav.url_for_inbox(nav.filter, "", None)),
        );
        (mapped, bar)
    } else {
        let mapped = all_messages
            .iter()
            .filter(|m| match nav.filter {
                "alerts" => !m.alerts.is_empty(),
                "archived" => m.is_archived,
                _ => true,
            })
            .map(|m| ListRow {
                id: m.id.clone(),
                sender: m.sender.clone(),
                subject: m.subject.clone(),
                date_iso: m.date_iso.clone(),
                snippet: m.visible_text.chars().take(90).collect(),
                tags: m.tags.clone(),
                alert_count: m.alerts.len(),
                is_archived: m.is_archived,
            })
            .collect();
        (mapped, String::new())
    };

    let effective_id: Option<&str> = nav
        .selected_id
        .filter(|id| !id.is_empty())
        .or_else(|| rows.first().map(|r| r.id.as_str()));

    let selected_record: Option<MessageRecord> = match effective_id {
        Some(id) => {
            if let Some(found) = all_messages.iter().find(|m| m.id == id).cloned() {
                Some(found)
            } else {
                state
                    .store
                    .get_thread(id)
                    .await
                    .ok()
                    .and_then(|t| t.into_iter().find(|m| m.id == id))
            }
        }
        None => None,
    };

    let mut list_html = String::new();
    if rows.is_empty() {
        list_html.push_str(
            r#"<div class="empty-list">No messages found for the current filter or query.</div>"#,
        );
    } else {
        for row in &rows {
            let is_selected = effective_id.is_some_and(|id| id == row.id);
            let active_cls = if is_selected { " mail-row-active" } else { "" };
            let href = nav.url_for_inbox(nav.filter, nav.q, Some(&row.id));

            let mut pills = String::new();
            if row.alert_count > 0 {
                let _ = write!(
                    pills,
                    r#"<span class="badge badge-crit badge-xs">{icon} <span class="tab-num">{}</span></span>"#,
                    row.alert_count,
                    icon = ICON_SHIELD,
                );
            }
            if row.is_archived {
                pills.push_str(r#"<span class="badge badge-neutral badge-xs">archived</span>"#);
            }
            for t in row.tags.iter().take(3) {
                let _ = write!(
                    pills,
                    r#"<span class="badge badge-neutral badge-xs">{}</span>"#,
                    html_escape(t)
                );
            }

            let short_date = row
                .date_iso
                .get(..16)
                .unwrap_or(&row.date_iso)
                .replace('T', " ");
            let _ = write!(
                list_html,
                r#"<a class="mail-row{active_cls}" href="{href}">
                    <div class="mail-row-top">
                        <span class="mail-sender">{sender}</span>
                        <span class="mail-date tab-num">{date}</span>
                    </div>
                    <div class="mail-subject">{subject}</div>
                    <div class="mail-snippet">{snippet}</div>
                    <div class="mail-pills">{pills}</div>
                </a>"#,
                href = html_escape(&href),
                sender = html_escape(&row.sender),
                date = html_escape(&short_date),
                subject = html_escape(&row.subject),
                snippet = html_escape(&row.snippet),
            );
        }
    }

    let detail_html = if let Some(msg) = selected_record {
        let mut alert_banner = String::new();
        if !msg.alerts.is_empty() {
            let mut items = String::new();
            for a in &msg.alerts {
                let _ = write!(
                    items,
                    r#"<li><strong>{label}</strong> (<span class="tab-num">×{count}</span>): {note}</li>"#,
                    label = human_alert_label(&a.kind),
                    count = a.count,
                    note = html_escape(&a.note)
                );
            }
            let _ = write!(
                alert_banner,
                r#"<div class="soft-banner-crit">
                    <div class="soft-banner-title">{icon}<span>Blocked {count} hidden AI trap(s) before your AI read this email</span></div>
                    <ul class="reason-list">{items}</ul>
                </div>"#,
                icon = ICON_SHIELD,
                count = msg.alerts.len(),
            );
        }

        let mut tags_html = String::new();
        if msg.tags.is_empty() {
            tags_html.push_str(r#"<span class="muted">None</span>"#);
        } else {
            for t in &msg.tags {
                let _ = write!(
                    tags_html,
                    r#"<span class="badge badge-info">{}</span> "#,
                    html_escape(t)
                );
            }
        }

        let archived_pill = if msg.is_archived {
            r#"<span class="badge badge-neutral">Archived</span>"#
        } else {
            ""
        };

        let archive_label = if msg.is_archived {
            "Archived"
        } else {
            "Archive"
        };

        let srcdoc = iframe_srcdoc(&msg.safe_html, nav.theme);

        format!(
            r#"<div class="detail-head">
                <div class="detail-title-row">
                    <h2>{subject}</h2>
                    <div class="badge-row">
                        <span class="badge badge-neutral">{account}</span>
                        <span class="badge badge-neutral">{folder}</span>
                        {archived_pill}
                    </div>
                </div>
                <dl class="meta-grid">
                    <div class="meta-pair"><dt>From</dt><dd>{from}</dd></div>
                    <div class="meta-pair"><dt>To</dt><dd>{to}</dd></div>
                    <div class="meta-pair"><dt>Folder</dt><dd>{folder}</dd></div>
                    <div class="meta-pair"><dt>Date</dt><dd class="tab-num">{date}</dd></div>
                    <div class="meta-pair meta-span"><dt>Tags</dt><dd>{tags_html}</dd></div>
                </dl>
            </div>
            {alert_banner}
            <div class="preview-well reader-well">
                <iframe class="reader-frame" sandbox="" srcdoc="{srcdoc}"></iframe>
            </div>
            <div class="detail-actions">
                <form method="POST" action="/inbox/{id}/archive" class="inline-form">
                    <input type="hidden" name="token" value="{tok}">
                    <input type="hidden" name="theme" value="{theme}">
                    <input type="hidden" name="filter" value="{filter}">
                    <input type="hidden" name="q" value="{q}">
                    <button type="submit" class="btn btn-secondary">{archive_icon}<span>{archive_label}</span></button>
                </form>
                <form method="POST" action="/inbox/{id}/tag" class="tag-form">
                    <input type="hidden" name="token" value="{tok}">
                    <input type="hidden" name="theme" value="{theme}">
                    <input type="hidden" name="filter" value="{filter}">
                    <input type="hidden" name="q" value="{q}">
                    <input type="text" name="tag" placeholder="Add tag..." class="pill-input" required>
                    <button type="submit" class="btn btn-primary btn-sm">{tag_icon}<span>Add Tag</span></button>
                </form>
            </div>"#,
            subject = html_escape(&msg.subject),
            account = html_escape(&msg.account_id),
            folder = html_escape(&msg.folder),
            from = html_escape(&msg.sender),
            to = html_escape(&msg.recipients.join(", ")),
            date = html_escape(&msg.date_iso),
            id = html_escape(&msg.id),
            tok = html_escape(nav.token),
            theme = nav.theme.as_str(),
            filter = html_escape(nav.filter),
            q = html_escape(nav.q),
            archive_icon = ICON_ARCHIVE,
            tag_icon = ICON_TAG,
        )
    } else {
        r#"<div class="empty-well">
            <p class="empty-title">Select a message to inspect</p>
            <p class="muted">Every message body is rendered inside a zero-script sandboxed iframe after deterministic HTML &amp; Unicode sanitization.</p>
        </div>"#
            .to_string()
    };

    format!(
        r#"<div class="page-head">
            <div>
                <h1>Local Inbox</h1>
                <p class="page-sub">Sanitized mail store with offline CJK/Vietnamese/English Turso FTS BM25 search</p>
            </div>
        </div>
        <div class="filter-bar">{filter_pills}</div>
        {search_bar_html}
        <section class="split-pane">
            <div class="split-list">{list_html}</div>
            <div class="split-detail">{detail_html}</div>
        </section>"#
    )
}

async fn render_calendar_view(state: &WebState) -> String {
    let events = state.store.list_calendar_events().await.unwrap_or_default();
    let now = Utc::now();
    let mut window_start = now - Duration::hours(12);
    let mut window_end = now + Duration::days(10);

    let mut occurrences = expand_events(&events, window_start, window_end);
    if occurrences.is_empty()
        && let Some(earliest) = events.iter().map(|e| e.start_utc).min()
    {
        window_start = earliest - Duration::days(1);
        window_end = earliest + Duration::days(10);
        occurrences = expand_events(&events, window_start, window_end);
    }

    // Choose the first active occurrence's day (08:00-19:00 UTC) for 45-min Free/Busy slot calculation
    let fb_day = occurrences
        .first()
        .map(|o| o.start_utc.date_naive())
        .unwrap_or_else(|| (now + Duration::days(1)).date_naive());
    let fb_start = Utc.from_utc_datetime(&fb_day.and_hms_opt(8, 0, 0).expect("valid hms"));
    let fb_end = Utc.from_utc_datetime(&fb_day.and_hms_opt(19, 0, 0).expect("valid hms"));
    let freebusy = compute_free_busy(&events, fb_start, fb_end, 45);

    let mut agenda_cards = String::new();
    if occurrences.is_empty() {
        agenda_cards.push_str(
            r#"<div class="empty-well">
                <p class="empty-title">No upcoming calendar occurrences</p>
                <p class="muted">Import an .ics feed or launch with <code>--sample</code> to inspect RRULE expansion and CLDR timezone normalization.</p>
            </div>"#,
        );
    } else {
        for occ in &occurrences {
            let override_pill = if occ.is_override {
                r#"<span class="badge badge-info">Override</span>"#
            } else {
                ""
            };
            let loc_html = if occ.location.is_empty() {
                String::new()
            } else {
                format!(
                    r#"<div class="event-meta">Location: {}</div>"#,
                    html_escape(&occ.location)
                )
            };
            let desc_html = if occ.description.is_empty() {
                String::new()
            } else {
                format!(
                    r#"<div class="event-desc">{}</div>"#,
                    html_escape(&occ.description)
                )
            };

            let mut warning_banner = String::new();
            if occ.is_external_unaccepted || !occ.alerts.is_empty() {
                let mut lines = String::new();
                let has_untrusted_alert = occ
                    .alerts
                    .iter()
                    .any(|a| matches!(a.kind, AlertKind::UntrustedExternalInvite));
                if occ.is_external_unaccepted && !has_untrusted_alert {
                    lines.push_str(
                        r#"<li><strong>UntrustedExternalInvite</strong>: Unaccepted external .ics invite is isolated from autonomous calendar actions.</li>"#,
                    );
                }
                for a in &occ.alerts {
                    let _ = write!(
                        lines,
                        r#"<li><strong>{:?}</strong> (<span class="tab-num">×{}</span>): {}</li>"#,
                        a.kind,
                        a.count,
                        html_escape(&a.note)
                    );
                }
                let _ = write!(
                    warning_banner,
                    r#"<div class="soft-banner-warn">
                        <div class="soft-banner-title">{icon}<span>Calendar Firewall Advisory</span></div>
                        <ul class="reason-list">{lines}</ul>
                    </div>"#,
                    icon = ICON_SHIELD,
                );
            }

            let _ = write!(
                agenda_cards,
                r#"<article class="card event-card">
                    <div class="card-head">
                        <div class="event-time tab-num">{clock} {day} &middot; {start}&ndash;{end} UTC</div>
                        <div class="badge-row">
                            <span class="badge badge-neutral">{cal}</span>
                            <span class="badge badge-safe">{tz}</span>
                            {override_pill}
                        </div>
                    </div>
                    <h3 class="event-title">{summary}</h3>
                    {loc_html}
                    {desc_html}
                    {warning_banner}
                </article>"#,
                clock = ICON_CLOCK,
                day = occ.start_utc.format("%Y-%m-%d"),
                start = occ.start_utc.format("%H:%M"),
                end = occ.end_utc.format("%H:%M"),
                cal = html_escape(&occ.calendar_id),
                tz = html_escape(&occ.timezone),
                summary = html_escape(&occ.summary),
            );
        }
    }

    // Build a pure-CSS visual hourly day timeline (08:00 -> 19:00 = 11 hours * 48px = 528px)
    const PX_PER_HOUR: f64 = 48.0;
    const START_HOUR: i64 = 8;
    const END_HOUR: i64 = 19;
    let total_height_px = (END_HOUR - START_HOUR) as f64 * PX_PER_HOUR;

    let mut hour_lines = String::new();
    for h in START_HOUR..=END_HOUR {
        let top = (h - START_HOUR) as f64 * PX_PER_HOUR;
        let _ = write!(
            hour_lines,
            r#"<div class="tl-hour" style="top:{top:.1}px"><span class="tl-hour-lbl tab-num">{h:02}:00</span><span class="tl-hour-line"></span></div>"#
        );
    }

    let mut timeline_blocks = String::new();
    let day_start_min = START_HOUR * 60;
    let day_end_min = END_HOUR * 60;
    for slot in &freebusy.free_slots {
        let s_min = (slot.start_utc.signed_duration_since(fb_start).num_minutes() + day_start_min)
            .clamp(day_start_min, day_end_min);
        let e_min = (slot.end_utc.signed_duration_since(fb_start).num_minutes() + day_start_min)
            .clamp(day_start_min, day_end_min);
        if e_min > s_min {
            let top = (s_min - day_start_min) as f64 / 60.0 * PX_PER_HOUR + 2.0;
            let height = ((e_min - s_min) as f64 / 60.0 * PX_PER_HOUR - 4.0).max(28.0);
            let _ = write!(
                timeline_blocks,
                r#"<div class="tl-block tl-slot-free" style="top:{top:.1}px;height:{height:.1}px">
                    <span class="tl-block-title">Free on all calendars</span>
                    <span class="tl-block-meta tab-num">{s}&ndash;{e} &middot; {dur} min</span>
                </div>"#,
                s = slot.start_utc.format("%H:%M"),
                e = slot.end_utc.format("%H:%M"),
                dur = slot.duration_minutes,
            );
        }
    }
    for occ in &occurrences {
        if occ.start_utc.date_naive() != fb_day {
            continue;
        }
        let s_min = (occ.start_utc.signed_duration_since(fb_start).num_minutes() + day_start_min)
            .clamp(day_start_min, day_end_min);
        let e_min = (occ.end_utc.signed_duration_since(fb_start).num_minutes() + day_start_min)
            .clamp(day_start_min, day_end_min);
        if e_min > s_min {
            let top = (s_min - day_start_min) as f64 / 60.0 * PX_PER_HOUR + 2.0;
            let height = ((e_min - s_min) as f64 / 60.0 * PX_PER_HOUR - 4.0).max(32.0);
            let personal = is_personal_calendar(&occ.calendar_id);
            let cls = if personal {
                "tl-block tl-event-personal"
            } else {
                "tl-block tl-event-work"
            };
            let kind_lbl = if personal { "Personal" } else { "Work" };
            let _ = write!(
                timeline_blocks,
                r#"<div class="{cls}" style="top:{top:.1}px;height:{height:.1}px">
                    <div class="tl-block-top">
                        <span class="tl-block-title">{summary}</span>
                        <span class="tl-kind-tag">{kind_lbl}</span>
                    </div>
                    <span class="tl-block-meta tab-num">{s}&ndash;{e} &middot; {cal}</span>
                </div>"#,
                summary = html_escape(&occ.summary),
                s = occ.start_utc.format("%H:%M"),
                e = occ.end_utc.format("%H:%M"),
                cal = html_escape(&occ.calendar_id),
            );
        }
    }

    let mut slots_html = String::new();
    if freebusy.free_slots.is_empty() {
        slots_html.push_str(r#"<p class="muted">No 45+ minute free slots in this window.</p>"#);
    } else {
        for slot in &freebusy.free_slots {
            let _ = write!(
                slots_html,
                r#"<div class="slot-row">
                    <span class="tab-num slot-time">{}&ndash;{}</span>
                    <span class="badge badge-safe tab-num">{} min free</span>
                </div>"#,
                slot.start_utc.format("%H:%M"),
                slot.end_utc.format("%H:%M"),
                slot.duration_minutes,
            );
        }
    }

    let mut busy_html = String::new();
    for b in &freebusy.busy {
        let _ = write!(
            busy_html,
            r#"<div class="slot-row slot-busy">
                <span class="tab-num">{}&ndash;{}</span>
                <span class="muted tab-num">{} min busy</span>
            </div>"#,
            b.start_utc.format("%H:%M"),
            b.end_utc.format("%H:%M"),
            b.duration_minutes,
        );
    }
    if busy_html.is_empty() {
        busy_html.push_str(r#"<p class="muted">No busy blocks in this window.</p>"#);
    }

    format!(
        r#"<div class="page-head">
            <div>
                <h1>Your Combined Calendar</h1>
                <p class="page-sub">Work and personal calendars merged in one timeline so your AI never double-books you.</p>
            </div>
        </div>
        <div class="cal-grid">
            <section class="stack">
                <div class="card timeline-card">
                    <div class="card-head">
                        <div>
                            <h2>Combined Day Timeline</h2>
                            <p class="muted tab-num fb-window">{fb_day} &middot; Work + Personal merged</p>
                        </div>
                        <div class="tl-legend">
                            <span class="tl-leg-item"><span class="tl-leg-dot tl-dot-work"></span>Work</span>
                            <span class="tl-leg-item"><span class="tl-leg-dot tl-dot-personal"></span>Personal</span>
                            <span class="tl-leg-item"><span class="tl-leg-dot tl-dot-free"></span>Open slot</span>
                        </div>
                    </div>
                    <div class="timeline-canvas" style="height:{total_height_px:.0}px">
                        {hour_lines}
                        <div class="timeline-events">{timeline_blocks}</div>
                    </div>
                </div>
                <details class="card-tech">
                    <summary>All upcoming events (<span class="tab-num">{occ_count}</span> &middot; {win_start} &rarr; {win_end})</summary>
                    <div class="stack" style="margin-top:12px">{agenda_cards}</div>
                </details>
            </section>
            <aside class="stack">
                <div class="card">
                    <div class="card-head">
                        <h2>Best Open Slots</h2>
                        <span class="badge badge-safe tab-num">&ge; 45 min</span>
                    </div>
                    <p class="muted tab-num fb-window">Free across every connected calendar</p>
                    <div class="slot-list">{slots_html}</div>
                    <div class="divider"></div>
                    <h3 class="subhead">Busy Times (<span class="tab-num">{busy_count}</span>)</h3>
                    <div class="slot-list">{busy_html}</div>
                </div>
            </aside>
        </div>"#,
        occ_count = occurrences.len(),
        win_start = window_start.format("%Y-%m-%d"),
        win_end = window_end.format("%Y-%m-%d"),
        fb_day = fb_day.format("%Y-%m-%d"),
        busy_count = freebusy.busy.len(),
    )
}

async fn render_firewall_view(state: &WebState, nav: &NavCtx<'_>) -> String {
    let mail_alerts = state
        .store
        .list_messages_with_alerts(50)
        .await
        .unwrap_or_default();
    let cal_alerts: Vec<_> = state
        .store
        .list_calendar_events()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|e| !e.alerts.is_empty())
        .collect();
    let undos = state.store.list_undo_entries(40).await.unwrap_or_default();
    let audits = state.store.recent_audit(50).await.unwrap_or_default();

    let mut alert_rows = String::new();
    for m in &mail_alerts {
        for a in &m.alerts {
            let _ = write!(
                alert_rows,
                r#"<tr><td>Email</td><td class="cell-strong">{}</td><td><span class="badge badge-crit">{:?}</span></td><td class="tab-num">{}</td><td class="muted">{}</td></tr>"#,
                html_escape(&m.subject),
                a.kind,
                a.count,
                html_escape(&a.note),
            );
        }
    }
    for e in &cal_alerts {
        for a in &e.alerts {
            let _ = write!(
                alert_rows,
                r#"<tr><td>Calendar (.ics)</td><td class="cell-strong">{}</td><td><span class="badge badge-high">{:?}</span></td><td class="tab-num">{}</td><td class="muted">{}</td></tr>"#,
                html_escape(&e.summary),
                a.kind,
                a.count,
                html_escape(&a.note),
            );
        }
    }
    if alert_rows.is_empty() {
        alert_rows.push_str(
            r#"<tr><td colspan="5" class="muted">No sanitization alerts recorded.</td></tr>"#,
        );
    }

    let mut undo_rows = String::new();
    for u in &undos {
        let action_cell = if u.undone_at.is_none() {
            format!(
                r#"<form method="POST" action="/undo/{tx}" class="inline-form">
                    <input type="hidden" name="token" value="{tok}">
                    <input type="hidden" name="view" value="firewall">
                    <input type="hidden" name="theme" value="{theme}">
                    <button type="submit" class="btn btn-secondary btn-sm">{icon}<span>Undo</span></button>
                </form>"#,
                tx = html_escape(&u.tx_id),
                tok = html_escape(nav.token),
                theme = nav.theme.as_str(),
                icon = ICON_UNDO,
            )
        } else {
            r#"<span class="badge badge-safe">Undone</span>"#.to_string()
        };
        let _ = write!(
            undo_rows,
            r#"<tr><td><code class="tab-num">{}</code></td><td><span class="badge badge-neutral">{}</span></td><td><code class="tab-num">{}</code></td><td class="muted tab-num">{}</td><td>{}</td></tr>"#,
            html_escape(&u.tx_id),
            html_escape(&u.action),
            html_escape(&u.target_id),
            html_escape(u.created_at.get(..19).unwrap_or(&u.created_at)),
            action_cell,
        );
    }
    if undo_rows.is_empty() {
        undo_rows.push_str(
            r#"<tr><td colspan="5" class="muted">No reversible organize mutations recorded yet.</td></tr>"#,
        );
    }

    let mut audit_rows = String::new();
    for a in &audits {
        let _ = write!(
            audit_rows,
            r#"<tr><td class="muted tab-num">{}</td><td>{}</td><td><span class="badge badge-neutral">{}</span></td><td class="cell-strong">{}</td><td><code class="tab-num">{}</code></td></tr>"#,
            html_escape(a.ts.get(..19).unwrap_or(&a.ts)),
            html_escape(&a.actor),
            html_escape(&a.ring),
            html_escape(&a.action),
            html_escape(&a.target),
        );
    }
    if audit_rows.is_empty() {
        audit_rows.push_str(
            r#"<tr><td colspan="5" class="muted">No audit entries recorded yet.</td></tr>"#,
        );
    }

    format!(
        r#"<div class="page-head">
            <div>
                <h1>Prompt-Injection Firewall &amp; Audit</h1>
                <p class="page-sub">Deterministic HTML, CSS, invisible Unicode &amp; .ics sanitization alerts, reversible undo journal, and append-only audit trail</p>
            </div>
        </div>

        <section class="section-block">
            <div class="section-head"><h2>Sanitization Alerts (Email &amp; Calendar)</h2></div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Source</th><th>Subject / Summary</th><th>Vector</th><th>Hits</th><th>Sanitizer Note</th></tr></thead>
                    <tbody>{alert_rows}</tbody>
                </table>
            </div>
        </section>

        <section class="section-block">
            <div class="section-head"><h2>Reversible Undo Journal</h2></div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Transaction</th><th>Action</th><th>Target</th><th>Timestamp</th><th>Rollback</th></tr></thead>
                    <tbody>{undo_rows}</tbody>
                </table>
            </div>
        </section>

        <section class="section-block">
            <div class="section-head"><h2>Append-Only Audit Log</h2></div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Timestamp</th><th>Actor</th><th>Ring</th><th>Action</th><th>Target</th></tr></thead>
                    <tbody>{audit_rows}</tbody>
                </table>
            </div>
        </section>"#
    )
}

fn render_mcp_view(state: &WebState) -> String {
    let rings = [
        (
            CapabilityRing::Read,
            "Read-only search, thread reading, alerts, agenda, free/busy, audit",
        ),
        (
            CapabilityRing::Organize,
            "Adds reversible mail_tag & mail_archive (backed by undo_journal)",
        ),
        (
            CapabilityRing::Draft,
            "Adds local drafts, attendee-free tentative holds & schedule assist",
        ),
        (
            CapabilityRing::Dispatch,
            "Adds SHA-256 HITL outbox staging (cannot self-approve or send)",
        ),
    ];

    let mut ring_rows = String::new();
    for (ring, scope) in rings {
        let tools = McpServer::tools_for_ring(ring);
        let bytes = McpServer::tools_list_json_bytes(ring);
        let kb = bytes as f64 / 1024.0;
        let factor = if bytes > 0 {
            GOOGLE_MCP_SCHEMA_BYTES as f64 / bytes as f64
        } else {
            0.0
        };
        let active_badge = if ring == state.ring {
            r#" <span class="badge badge-safe">Active</span>"#
        } else {
            ""
        };

        let mut tool_pills = String::new();
        for t in &tools {
            if let Some(name) = t.get("name").and_then(|v| v.as_str()) {
                let _ = write!(
                    tool_pills,
                    r#"<code class="tool-chip">{}</code> "#,
                    html_escape(name)
                );
            }
        }

        let _ = write!(
            ring_rows,
            r#"<tr>
                <td class="cell-strong">{ring_name}{active_badge}<div class="muted cell-sub">{scope}</div></td>
                <td class="tab-num">{tool_count}</td>
                <td class="tab-num">{kb:.2} KB <span class="muted">({factor:.0}× smaller vs 551 KB)</span></td>
                <td><div class="tool-wrap">{tool_pills}</div></td>
            </tr>"#,
            ring_name = html_escape(ring.as_str()),
            tool_count = tools.len(),
        );
    }

    let claude_cfg = html_escape(
        "# Auto-merge into project .mcp.json or Claude Desktop config\n\
         wardbox integrate claude-code --ring read --write\n\
         wardbox integrate claude-desktop --ring read --with-fnox --write\n\n\
         {\n\
           \"mcpServers\": {\n\
             \"wardbox\": { \"command\": \"wardbox\", \"args\": [\"mcp\", \"--ring\", \"read\"] }\n\
           }\n\
         }",
    );

    let gemini_agy_cfg = html_escape(
        "# Gemini CLI (~/.gemini/settings.json) & Antigravity CLI (agy)\n\
         wardbox integrate gemini-cli --ring read --with-fnox --write\n\
         wardbox integrate agy --ring read --with-fnox --write\n\n\
         # Preview every supported client target in one command\n\
         wardbox integrate all --ring read",
    );

    let codex_cfg = html_escape(
        "# Safe-merge [mcp_servers.wardbox] into ~/.codex/config.toml\n\
         wardbox integrate codex --ring draft --with-fnox --write\n\n\
         [mcp_servers.wardbox]\n\
         command = \"fnox\"\n\
         args = [\"exec\", \"--\", \"wardbox\", \"mcp\", \"--ring\", \"draft\"]",
    );

    let chatgpt_oauth_cfg = html_escape(
        "# 1. Start Streamable HTTP MCP with OAuth 2.1 auto-discovery (RFC 9728 + 8414 + DCR + PKCE S256)\n\
         wardbox mcp --ring read --http 127.0.0.1:8787 --public-url https://<your-tunnel>\n\n\
         # 2. Expose locally via Cloudflare Tunnel or Tailscale Funnel\n\
         cloudflared tunnel --url http://127.0.0.1:8787\n\
         # OR: tailscale funnel 8787\n\n\
         # 3. Connect https://<your-tunnel>/mcp in ChatGPT or Claude.ai Remote Connectors\n\
         #    Paste the per-run local unlock token on the zero-JS consent screen",
    );

    let agents_cfg = html_escape(
        "# OpenCode (opencode.json), Cursor (.cursor/mcp.json), OpenClaw (~/.openclaw/openclaw.json)\n\
         wardbox integrate opencode --ring draft --write\n\
         wardbox integrate cursor --ring draft --write\n\
         wardbox integrate openclaw --ring dispatch --write\n\n\
         # OpenClaw safety: 4-ring capability boundary lives in Rust outside the LLM —\n\
         # context compaction can never unlock EXPUNGE or bypass HITL SHA-256 approval",
    );

    let fnox_cfg = html_escape(
        "# 1. Generate commit-safe fnox.toml (keychain / age / 1password / bitwarden)\n\
         wardbox auth fnox-init --provider keychain\n\n\
         # 2. Store credentials in fnox & reference as fnox:<KEY> in config.toml\n\
         fnox set WARDBOX_FASTMAIL_TOKEN\n\
         # password_ref = \"fnox:WARDBOX_FASTMAIL_TOKEN\"\n\n\
         # 3. Run wardbox or wrap any client config with --with-fnox\n\
         fnox exec -- wardbox sync\n\
         wardbox integrate claude-code --with-fnox --write",
    );

    let sync_dispatch_cfg = html_escape(
        "# Zero-CASA BYO Google Cloud OAuth2 (setup guide + PKCE loopback flow)\n\
         wardbox auth google --setup\n\
         wardbox auth google --save-to-fnox WARDBOX_GOOGLE_REFRESH_TOKEN\n\n\
         # Live IMAP / JMAP / CalDAV sync into local Turso FTS store\n\
         wardbox sync --folder INBOX --limit 50\n\n\
         # Out-of-band SHA-256 approval + immediate SMTP / JMAP transmission\n\
         wardbox outbox approve <id> --dispatch\n\n\
         # Inspect 30+ global & APAC provider presets\n\
         wardbox auth presets",
    );

    format!(
        r#"<div class="page-head">
            <div>
                <h1>MCP Capability Rings &amp; Universal Client Setup</h1>
                <p class="page-sub">Least-privilege 4-ring tool exposure &middot; compact JSON schema vs 551 KB Google Workspace MCP &middot; OAuth 2.1 + fnox ready</p>
            </div>
        </div>

        <section class="section-block">
            <div class="section-head"><h2>4-Ring Security Matrix</h2></div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Ring &amp; Scope</th><th>Tools</th><th>Schema Size</th><th>Exposed Tool Surface</th></tr></thead>
                    <tbody>{ring_rows}</tbody>
                </table>
            </div>
        </section>

        <div class="code-grid">
            <section class="card">
                <div class="card-head">
                    <h2>Claude Code &amp; Claude Desktop</h2>
                    <span class="badge badge-info">stdio JSON</span>
                </div>
                <p class="muted">Drop into <code>.mcp.json</code> or <code>claude_desktop_config.json</code> with safe merge. Raise <code>--ring</code> only when needed.</p>
                <pre class="code-block"><code>{claude_cfg}</code></pre>
            </section>

            <section class="card">
                <div class="card-head">
                    <h2>Gemini CLI &amp; Antigravity (agy)</h2>
                    <span class="badge badge-info">mcpServers</span>
                </div>
                <p class="muted">Safely merges <code>wardbox</code> into <code>~/.gemini/settings.json</code> or Antigravity CLI config without touching sibling servers.</p>
                <pre class="code-block"><code>{gemini_agy_cfg}</code></pre>
            </section>

            <section class="card">
                <div class="card-head">
                    <h2>OpenAI Codex CLI</h2>
                    <span class="badge badge-neutral">TOML</span>
                </div>
                <p class="muted">Merges <code>[mcp_servers.wardbox]</code> into <code>~/.codex/config.toml</code> with optional <code>fnox exec --</code> wrapping.</p>
                <pre class="code-block"><code>{codex_cfg}</code></pre>
            </section>

            <section class="card">
                <div class="card-head">
                    <h2>ChatGPT &amp; Claude.ai Remote OAuth 2.1</h2>
                    <span class="badge badge-dispatched">OAuth 2.1 + PKCE</span>
                </div>
                <p class="muted">Standard RFC 9728 / RFC 8414 / RFC 7591 DCR discovery with zero-JS local unlock-token consent over HTTPS tunnels.</p>
                <pre class="code-block"><code>{chatgpt_oauth_cfg}</code></pre>
            </section>

            <section class="card">
                <div class="card-head">
                    <h2>OpenCode / Cursor / OpenClaw</h2>
                    <span class="badge badge-neutral">Multi-Agent</span>
                </div>
                <p class="muted">One-command safe config merge for local coding agents and autonomous loops with Rust-enforced ring isolation.</p>
                <pre class="code-block"><code>{agents_cfg}</code></pre>
            </section>

            <section class="card">
                <div class="card-head">
                    <h2>fnox Secret Vault Quick-Start</h2>
                    <span class="badge badge-safe">Zero Plaintext</span>
                </div>
                <p class="muted">Resolve <code>fnox:&lt;KEY&gt;</code> references from Keychain, age, 1Password, or Bitwarden — never commit tokens to disk.</p>
                <pre class="code-block"><code>{fnox_cfg}</code></pre>
            </section>
        </div>

        <section class="card section-block">
            <div class="card-head">
                <h2>Live Sync, Zero-CASA BYO Google OAuth2 &amp; Dispatch</h2>
                <span class="badge badge-safe">$0 / yr</span>
            </div>
            <p class="muted">Sync real IMAP/JMAP/CalDAV mailboxes through the sanitizer firewall and dispatch approved SHA-256 outbox items over SMTP/JMAP.</p>
            <pre class="code-block"><code>{sync_dispatch_cfg}</code></pre>
        </section>"#
    )
}

fn render_shell(
    state: &WebState,
    nav: &NavCtx<'_>,
    stats: &StoreStats,
    mcp_bytes: usize,
    flash_banner: &str,
    view_body: &str,
) -> String {
    let mcp_kb = mcp_bytes as f64 / 1024.0;
    let nav_items = [
        (
            ActiveView::Outbox,
            "Waiting to Send",
            ICON_OUTBOX,
            stats.pending_outbox.to_string(),
        ),
        (
            ActiveView::Inbox,
            "Inbox",
            ICON_INBOX,
            stats.messages.to_string(),
        ),
        (
            ActiveView::Calendar,
            "Calendar",
            ICON_CALENDAR,
            stats.calendar_events.to_string(),
        ),
        (
            ActiveView::Firewall,
            "Blocked Traps",
            ICON_SHIELD,
            stats.sanitization_alerts.to_string(),
        ),
        (ActiveView::Mcp, "Connect AI", ICON_MCP, String::new()),
    ];

    let mut top_tabs = String::new();
    let mut side_nav = String::new();
    for (v, label, icon, count) in nav_items {
        let href = nav.url_for_view(v);
        let top_cls = if nav.view == v {
            "top-tab top-tab-active"
        } else {
            "top-tab"
        };
        let side_cls = if nav.view == v {
            "side-link side-link-active"
        } else {
            "side-link"
        };
        let _ = write!(
            top_tabs,
            r#"<a class="{top_cls}" href="{href}">{label}</a>"#,
            href = html_escape(&href),
        );
        let _ = write!(
            side_nav,
            r#"<a class="{side_cls}" href="{href}"><span class="side-link-l">{icon}<span>{label}</span></span><span class="side-count tab-num">{count}</span></a>"#,
            href = html_escape(&href),
        );
    }

    let (theme_icon, theme_label) = match nav.theme {
        Theme::Light => (ICON_MOON, "Dark"),
        Theme::Dark => (ICON_SUN, "Light"),
    };

    format!(
        r#"<!doctype html>
<html lang="en" data-theme="{theme}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>wardbox &mdash; Safe Mail &amp; Calendar for AI (wardbox HITL Approval Console)</title>
<style>{css}</style>
</head>
<body>
<header class="app-header">
  <div class="header-left">
    <a class="brand" href="{home_href}">{logo}<span class="brand-name">wardbox</span></a>
  </div>
  <nav class="top-tabs" aria-label="Primary sections">
    {top_tabs}
  </nav>
  <div class="header-right">
    <a class="btn btn-secondary btn-sm" href="{theme_href}" title="Toggle light or dark theme">{theme_icon}<span>{theme_label}</span></a>
    <span class="local-pill" title="Runs strictly on 127.0.0.1"><span class="local-dot" aria-hidden="true"></span>Private &middot; Local</span>
  </div>
</header>

<div class="app-shell">
  <aside class="sidebar">
    <div class="sidebar-top">
      <form method="GET" action="/" class="search-form" role="search">
        <input type="hidden" name="token" value="{tok}">
        <input type="hidden" name="theme" value="{theme}">
        <input type="hidden" name="view" value="inbox">
        <span class="search-icon">{search_icon}</span>
        <input type="search" name="q" value="{q}" placeholder="Search emails..." class="pill-search" aria-label="Search local mail">
      </form>
      <nav class="side-nav" aria-label="Studio navigation">
        {side_nav}
      </nav>
    </div>

    <div class="sidebar-foot">
      <details class="tech-details">
        <summary>Technical details</summary>
        <dl class="rail-meta">
          <div><dt>Safety Mode</dt><dd>Ring: {ring}</dd></div>
          <div><dt>Accounts</dt><dd class="tab-num">{accounts}</dd></div>
          <div><dt>Storage</dt><dd>Turso &middot; Local</dd></div>
          <div><dt>MCP Schema</dt><dd class="tab-num">{mcp_kb:.2} KB <span class="muted">/ 551 KB</span></dd></div>
          <div><dt>Host</dt><dd class="tab-num">127.0.0.1</dd></div>
        </dl>
      </details>
    </div>
  </aside>

  <main class="main-content">
    {flash_banner}
    {view_body}
  </main>
</div>
</body>
</html>"#,
        theme = nav.theme.as_str(),
        css = ASTRYX_CSS,
        home_href = html_escape(&nav.url_for_view(ActiveView::Outbox)),
        logo = ICON_LOGO,
        ring = html_escape(state.ring.as_str()),
        theme_href = html_escape(&nav.url_for_theme_toggle()),
        tok = html_escape(nav.token),
        search_icon = ICON_SEARCH,
        q = html_escape(nav.q),
        accounts = stats.accounts,
    )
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
    let theme = Theme::from_param(form.theme.as_deref()).as_str();
    let status = form.status.as_deref().unwrap_or("all");
    match state
        .store
        .approve_outbox(
            &id,
            form.digest.as_deref(),
            form.note.as_deref(),
            "human-web",
        )
        .await
    {
        Ok(_) => Redirect::to(&format!(
            "/?token={}&view=outbox&status={}&theme={}&msg={}",
            url_encode(&state.token),
            url_encode(status),
            theme,
            url_encode(&format!("approved-{id}")),
        ))
        .into_response(),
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
    let theme = Theme::from_param(form.theme.as_deref()).as_str();
    let status = form.status.as_deref().unwrap_or("all");
    match state
        .store
        .reject_outbox(&id, form.note.as_deref(), "human-web")
        .await
    {
        Ok(_) => Redirect::to(&format!(
            "/?token={}&view=outbox&status={}&theme={}&msg={}",
            url_encode(&state.token),
            url_encode(status),
            theme,
            url_encode(&format!("rejected-{id}")),
        ))
        .into_response(),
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
    let view = ActiveView::from_param(form.view.as_deref(), false).as_str();
    let theme = Theme::from_param(form.theme.as_deref()).as_str();
    match state.store.undo(&tx_id, "human-web").await {
        Ok(_) => {
            let mut target = format!(
                "/?token={}&view={}&theme={}&msg={}",
                url_encode(&state.token),
                view,
                theme,
                url_encode(&format!("undone-{tx_id}")),
            );
            if let Some(id) = form.id.as_deref().filter(|s| !s.is_empty()) {
                let _ = write!(target, "&id={}", url_encode(id));
            }
            Redirect::to(&target).into_response()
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

async fn handle_archive(
    State(state): State<WebState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Form(form): Form<InboxArchiveForm>,
) -> Response {
    if !check_token(&state.token, Some(&form.token), &headers) {
        return (StatusCode::UNAUTHORIZED, "Invalid CSRF token").into_response();
    }
    let theme = Theme::from_param(form.theme.as_deref()).as_str();
    let filter = form.filter.as_deref().unwrap_or("all");
    match state.store.archive_message(&id, "human-web").await {
        Ok(entry) => {
            let mut target = format!(
                "/?token={}&view=inbox&filter={}&theme={}&id={}&msg={}&undo_tx={}",
                url_encode(&state.token),
                url_encode(filter),
                theme,
                url_encode(&id),
                url_encode(&format!("archived-{id}")),
                url_encode(&entry.tx_id),
            );
            if let Some(q) = form.q.as_deref().filter(|s| !s.trim().is_empty()) {
                let _ = write!(target, "&q={}", url_encode(q));
            }
            Redirect::to(&target).into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Html(format!(
                "<p>Archive failed: {}</p>",
                html_escape(&err.to_string())
            )),
        )
            .into_response(),
    }
}

async fn handle_tag(
    State(state): State<WebState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Form(form): Form<InboxTagForm>,
) -> Response {
    if !check_token(&state.token, Some(&form.token), &headers) {
        return (StatusCode::UNAUTHORIZED, "Invalid CSRF token").into_response();
    }
    let tag = form.tag.trim();
    if tag.is_empty() {
        return (StatusCode::BAD_REQUEST, "Tag cannot be empty").into_response();
    }
    let theme = Theme::from_param(form.theme.as_deref()).as_str();
    let filter = form.filter.as_deref().unwrap_or("all");
    match state.store.tag_message(&id, tag, "human-web").await {
        Ok(entry) => {
            let mut target = format!(
                "/?token={}&view=inbox&filter={}&theme={}&id={}&msg={}&undo_tx={}",
                url_encode(&state.token),
                url_encode(filter),
                theme,
                url_encode(&id),
                url_encode(&format!("tagged-{id}")),
                url_encode(&entry.tx_id),
            );
            if let Some(q) = form.q.as_deref().filter(|s| !s.trim().is_empty()) {
                let _ = write!(target, "&q={}", url_encode(q));
            }
            Redirect::to(&target).into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Html(format!(
                "<p>Tag failed: {}</p>",
                html_escape(&err.to_string())
            )),
        )
            .into_response(),
    }
}

/// Starts the ephemeral localhost-only (`127.0.0.1`) Astryx Studio & HITL Approval Console.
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

const ASTRYX_CSS: &str = r#"
:root {
  color-scheme: light;
  --bg: #FFFFFF;
  --stage: #F3F5F7;
  --surface: #FFFFFF;
  --surface-subtle: rgba(5, 54, 89, 0.05);
  --surface-hover: rgba(5, 54, 89, 0.08);
  --surface-active: rgba(5, 54, 89, 0.095);
  --hairline: rgba(5, 54, 89, 0.08);
  --ink: #15110C;
  --ink-secondary: #3A4652;
  --ink-muted: #5B6B7A;
  --accent: #0064E0;
  --accent-soft: rgba(0, 130, 251, 0.14);
  --btn-primary-bg: #1B1B1B;
  --btn-primary-ink: #FFFFFF;
  --btn-primary-hover: #333333;
  --btn-secondary-bg: rgba(5, 54, 89, 0.075);
  --btn-secondary-ink: #15110C;
  --btn-secondary-hover: rgba(5, 54, 89, 0.13);
  --btn-danger-bg: #FFC4BE;
  --btn-danger-ink: #76000C;
  --btn-danger-hover: #FFB0A8;
  --btn-positive-bg: #0B7A2C;
  --btn-positive-ink: #FFFFFF;
  --badge-crit-bg: #FAC4BF;
  --badge-crit-ink: #7B0210;
  --badge-high-bg: #FCE49D;
  --badge-high-ink: #663604;
  --badge-info-bg: #C5DDFC;
  --badge-info-ink: #042F97;
  --badge-safe-bg: #C4E5C5;
  --badge-safe-ink: #09441F;
  --badge-dispatched-bg: #BCE3DE;
  --badge-dispatched-ink: #004D40;
  --code-bg: #FFFFFF;
  --code-ink: #15110C;
  --sheet-shadow: 0 1px 2px rgba(5, 54, 89, 0.05), 0 4px 14px rgba(5, 54, 89, 0.04);
  --dialog-shadow: 0 4px 6px rgba(0, 0, 0, 0.08), 0 12px 24px rgba(0, 0, 0, 0.12);
}
:root[data-theme="dark"] {
  color-scheme: dark;
  --bg: #1F1F22;
  --stage: #27272B;
  --surface: #17171A;
  --surface-subtle: rgba(255, 255, 255, 0.065);
  --surface-hover: rgba(255, 255, 255, 0.10);
  --surface-active: rgba(255, 255, 255, 0.13);
  --hairline: rgba(255, 255, 255, 0.08);
  --ink: #EBEDF0;
  --ink-secondary: #C5C9D0;
  --ink-muted: #9398A1;
  --accent: #52A8FF;
  --accent-soft: rgba(0, 130, 251, 0.22);
  --btn-primary-bg: #FFFFFF;
  --btn-primary-ink: #15110C;
  --btn-primary-hover: #E5E7EB;
  --btn-secondary-bg: rgba(255, 255, 255, 0.10);
  --btn-secondary-ink: #EBEDF0;
  --btn-secondary-hover: rgba(255, 255, 255, 0.16);
  --btn-danger-bg: rgba(255, 110, 100, 0.22);
  --btn-danger-ink: #FFB2B8;
  --btn-danger-hover: rgba(255, 110, 100, 0.32);
  --btn-positive-bg: #15803D;
  --btn-positive-ink: #FFFFFF;
  --badge-crit-bg: rgba(235, 64, 52, 0.24);
  --badge-crit-ink: #FFB2B8;
  --badge-high-bg: rgba(251, 206, 3, 0.20);
  --badge-high-ink: #FCE068;
  --badge-info-bg: rgba(0, 130, 251, 0.24);
  --badge-info-ink: #AFD7FF;
  --badge-safe-bg: rgba(11, 153, 31, 0.24);
  --badge-safe-ink: #A5F690;
  --badge-dispatched-bg: rgba(20, 184, 166, 0.22);
  --badge-dispatched-ink: #99F6E4;
  --code-bg: #17171A;
  --code-ink: #E5E7EB;
  --sheet-shadow: 0 2px 8px rgba(0, 0, 0, 0.24);
  --dialog-shadow: 0 4px 10px rgba(0, 0, 0, 0.34), 0 16px 32px rgba(0, 0, 0, 0.42);
}
*, *::before, *::after { box-sizing: border-box; }
::selection { background: var(--accent-soft); color: var(--accent); }
::-webkit-scrollbar { width: 8px; height: 8px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: var(--surface-active); border-radius: 9999px; }
::-webkit-scrollbar-thumb:hover { background: var(--ink-muted); }

body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: "Figtree", -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", ui-sans-serif, system-ui, sans-serif;
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
a { color: inherit; text-decoration: none; }
code, pre {
  font-family: "SF Mono", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
.tab-num { font-variant-numeric: tabular-nums; }
.muted { color: var(--ink-muted); }
.ink-danger { color: var(--badge-crit-ink); font-weight: 500; }

/* Top App Shell Header — borderless, open whitespace */
.app-header {
  position: sticky;
  top: 0;
  z-index: 20;
  height: 60px;
  background: var(--bg);
  padding: 0 24px;
  display: grid;
  grid-template-columns: 1fr auto 1fr;
  align-items: center;
  gap: 16px;
}
.header-left { display: flex; align-items: center; }
.brand { display: inline-flex; align-items: center; gap: 10px; font-weight: 600; font-size: 15px; letter-spacing: -0.015em; }
.brand-name { color: var(--ink); }
.top-tabs { display: flex; align-items: center; gap: 6px; }
.top-tab {
  padding: 6px 12px;
  border-radius: 10px;
  font-size: 14px;
  font-weight: 400;
  color: var(--ink-muted);
  transition: background-color 140ms ease, color 140ms ease;
}
.top-tab:hover { background: var(--surface-subtle); color: var(--ink); }
.top-tab-active { background: transparent; color: var(--ink); font-weight: 600; }
.header-right { display: flex; align-items: center; justify-content: flex-end; gap: 8px; }
.local-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 11px;
  border-radius: 9999px;
  background: var(--surface-subtle);
  border: 0;
  font-size: 12px;
  font-weight: 500;
  color: var(--ink-secondary);
}
.local-dot { width: 7px; height: 7px; border-radius: 9999px; background: #12B76A; display: inline-block; }

/* Shell Body & Left Rail — zero sidebar divider border */
.app-shell {
  display: grid;
  grid-template-columns: 256px minmax(0, 1fr);
  min-height: calc(100vh - 60px);
}
.sidebar {
  position: sticky;
  top: 60px;
  height: calc(100vh - 60px);
  background: var(--bg);
  padding: 12px 16px 20px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 18px;
  overflow-y: auto;
}
.search-form { position: relative; margin-bottom: 14px; }
.search-icon {
  position: absolute;
  left: 12px;
  top: 50%;
  transform: translateY(-50%);
  color: var(--ink-muted);
  display: inline-flex;
  pointer-events: none;
}
.pill-search {
  width: 100%;
  height: 36px;
  padding: 0 12px 0 36px;
  border-radius: 10px;
  border: 0;
  background: var(--surface-subtle);
  color: var(--ink);
  font-family: inherit;
  font-size: 13.5px;
  outline: none;
  transition: background-color 140ms ease, box-shadow 140ms ease;
}
.pill-search::placeholder { color: var(--ink-muted); }
.pill-search:hover { background: var(--surface-hover); }
.pill-search:focus { background: var(--surface); box-shadow: 0 0 0 2px var(--accent-soft), var(--sheet-shadow); }

.side-nav { display: flex; flex-direction: column; gap: 3px; }
.side-link {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 8px 12px;
  border-radius: 10px;
  border: 0;
  font-size: 14px;
  font-weight: 400;
  color: var(--ink-secondary);
  transition: background-color 140ms ease, color 140ms ease;
}
.side-link:hover { background: var(--surface-subtle); color: var(--ink); }
.side-link-active { background: var(--surface-active); color: var(--ink); font-weight: 600; }
.side-link-l { display: inline-flex; align-items: center; gap: 10px; }
.side-count { font-size: 12px; color: var(--ink-muted); }
.side-link-active .side-count { color: var(--ink); }

.sidebar-foot {
  background: var(--surface-subtle);
  border-radius: 14px;
  padding: 14px;
}
.rail-meta { margin: 0; display: flex; flex-direction: column; gap: 7px; font-size: 12px; }
.rail-meta div { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; }
.rail-meta dt { color: var(--ink-muted); }
.rail-meta dd { margin: 0; color: var(--ink); font-weight: 500; }

/* Main Content */
.main-content { padding: 24px 40px 72px; max-width: 1140px; width: 100%; }
.page-head { margin-bottom: 24px; }
.page-head h1 { margin: 0; font-size: 28px; font-weight: 600; letter-spacing: -0.025em; line-height: 1.2; color: var(--ink); }
.page-sub { margin: 6px 0 0; font-size: 14px; color: var(--ink-muted); }
h2 { margin: 0; font-size: 16px; font-weight: 600; letter-spacing: -0.015em; color: var(--ink); }
h3.subhead { margin: 0 0 10px; font-size: 13px; font-weight: 600; color: var(--ink-secondary); }

/* Astryx Borderless Banner / Toast */
.toast {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 16px;
  margin-bottom: 20px;
  border-radius: 12px;
  border: 0;
  background: var(--badge-safe-bg);
  color: var(--badge-safe-ink);
  font-size: 13.5px;
  font-weight: 500;
}
.toast-msg { display: inline-flex; align-items: center; gap: 8px; }

/* Borderless Tonal Telemetry Strip */
.telemetry-strip {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin-bottom: 24px;
}
.telemetry-cell {
  background: var(--stage);
  border: 0;
  border-radius: 14px;
  padding: 16px 18px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.telemetry-k { font-size: 12.5px; color: var(--ink-muted); font-weight: 500; }
.telemetry-v { font-size: 22px; font-weight: 600; letter-spacing: -0.02em; color: var(--ink); }

/* Astryx Underline Filter Tabs — zero bordered pills */
.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  margin-bottom: 22px;
  border-bottom: 1px solid var(--hairline);
}
.filter-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 9px 14px 10px;
  margin-bottom: -1px;
  border: 0;
  border-bottom: 2px solid transparent;
  border-radius: 0;
  background: transparent;
  color: var(--ink-muted);
  font-size: 13.5px;
  font-weight: 500;
  transition: color 140ms ease, border-color 140ms ease;
}
.filter-pill:hover { color: var(--ink); }
.pill-active {
  color: var(--ink);
  font-weight: 600;
  border-bottom-color: var(--ink);
}
.pill-active:hover { color: var(--ink); }

/* Authentic Meta Astryx Borderless Buttons (10px radius, 0px border, 0 shadow) */
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  height: 36px;
  padding: 0 14px;
  border-radius: 10px;
  border: 0;
  box-shadow: none;
  font-family: inherit;
  font-size: 14px;
  font-weight: 500;
  cursor: pointer;
  line-height: 1;
  transition: background-color 140ms ease, color 140ms ease;
}
.btn-sm { height: 32px; padding: 0 12px; font-size: 13px; border-radius: 9px; }
.btn-primary { background: var(--btn-primary-bg); color: var(--btn-primary-ink); }
.btn-primary:hover { background: var(--btn-primary-hover); }
.btn-secondary { background: var(--btn-secondary-bg); color: var(--btn-secondary-ink); }
.btn-secondary:hover { background: var(--btn-secondary-hover); }
.btn-ghost { background: transparent; color: var(--ink-secondary); }
.btn-ghost:hover { background: var(--surface-subtle); color: var(--ink); }
.btn-danger { background: var(--btn-danger-bg); color: var(--btn-danger-ink); }
.btn-danger:hover { background: var(--btn-danger-hover); }
.btn-positive { background: var(--btn-positive-bg); color: var(--btn-positive-ink); }
.inline-form { display: inline-flex; margin: 0; }

/* Authentic Meta Astryx Borderless Pastel Badges */
.badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 10px;
  border-radius: 9999px;
  font-size: 12px;
  font-weight: 500;
  line-height: 1.35;
  border: 0;
}
.badge-xs { padding: 2px 8px; font-size: 11px; }
.badge-crit { background: var(--badge-crit-bg); color: var(--badge-crit-ink); }
.badge-high { background: var(--badge-high-bg); color: var(--badge-high-ink); }
.badge-info { background: var(--badge-info-bg); color: var(--badge-info-ink); }
.badge-safe { background: var(--badge-safe-bg); color: var(--badge-safe-ink); }
.badge-dispatched { background: var(--badge-dispatched-bg); color: var(--badge-dispatched-ink); }
.badge-neutral { background: var(--surface-hover); color: var(--ink-secondary); }
.badge-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }

/* Borderless Tonal Cards & Floating Sheets */
.stack { display: flex; flex-direction: column; gap: 18px; }
.card {
  background: var(--stage);
  border: 0;
  border-radius: 18px;
  padding: 22px 24px;
  box-shadow: none;
}
.card-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 16px;
}
.card-id-group { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.mono-id { font-family: "SF Mono", ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; font-weight: 600; color: var(--ink); }
.digest-pill {
  font-family: "SF Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11.5px;
  padding: 4px 10px;
  border-radius: 8px;
  background: var(--surface-hover);
  color: var(--ink-secondary);
  border: 0;
}

.meta-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 24px;
  margin: 0 0 16px;
  padding: 4px 0;
  border: 0;
}
.meta-pair { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.meta-span { grid-column: 1 / -1; }
.meta-pair dt { font-size: 12px; font-weight: 500; color: var(--ink-muted); }
.meta-pair dd { margin: 0; font-size: 14px; color: var(--ink); overflow-wrap: anywhere; }
.subject-val { font-weight: 600; }

/* Borderless Tonal Banners */
.well-warning {
  background: var(--badge-high-bg);
  color: var(--badge-high-ink);
  border: 0;
  border-radius: 12px;
  padding: 13px 16px;
  margin-bottom: 16px;
}
.well-warning .badge-high {
  background: rgba(102, 54, 4, 0.14);
  color: var(--badge-high-ink);
}
:root[data-theme="dark"] .well-warning .badge-high {
  background: rgba(251, 206, 3, 0.26);
  color: var(--badge-high-ink);
}
.reason-list { margin: 8px 0 0; padding-left: 18px; font-size: 13px; color: inherit; }
.reason-list li { margin: 3px 0; }

.soft-banner-crit {
  background: var(--badge-crit-bg);
  border: 0;
  color: var(--badge-crit-ink);
  border-radius: 12px;
  padding: 13px 16px;
  margin-bottom: 16px;
}
.soft-banner-warn {
  background: var(--badge-high-bg);
  border: 0;
  color: var(--badge-high-ink);
  border-radius: 12px;
  padding: 12px 16px;
  margin-top: 14px;
}
.soft-banner-title { display: inline-flex; align-items: center; gap: 7px; font-weight: 600; font-size: 13.5px; }
.soft-banner-crit .reason-list, .soft-banner-warn .reason-list { color: inherit; }

/* Single Clean Floating Sheet for Sandboxed Preview (zero nested borders) */
.preview-well {
  background: transparent;
  border: 0;
  border-radius: 12px;
  padding: 0;
  margin-bottom: 16px;
}
.preview-frame {
  width: 100%;
  height: 172px;
  border: 0;
  border-radius: 12px;
  background: var(--surface);
  box-shadow: var(--sheet-shadow);
  display: block;
}
.reader-frame {
  width: 100%;
  height: 320px;
  border: 0;
  border-radius: 12px;
  background: var(--surface);
  box-shadow: var(--sheet-shadow);
  display: block;
}
.action-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; padding-top: 2px; }
.decision-foot { font-size: 13px; color: var(--ink-secondary); padding-top: 4px; }

.empty-well {
  background: var(--stage);
  border: 0;
  border-radius: 16px;
  padding: 36px 24px;
  text-align: center;
}
.empty-title { margin: 0 0 6px; font-weight: 600; color: var(--ink); }

/* Sections & Borderless Tables */
.section-block { margin-top: 32px; }
.section-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 14px;
}
.table-wrap {
  border: 0;
  border-radius: 16px;
  background: var(--stage);
  overflow-x: auto;
  padding: 4px 0;
}
table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
th, td { text-align: left; padding: 12px 16px; border-bottom: 1px solid var(--hairline); vertical-align: top; }
tr:last-child td { border-bottom: 0; }
th { font-size: 12px; font-weight: 600; color: var(--ink-muted); background: transparent; }
.cell-strong { font-weight: 500; color: var(--ink); }
.cell-sub { font-size: 12px; font-weight: 400; margin-top: 2px; }

/* Inbox Split-Pane — two tonal panels, zero box borders */
.search-status {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 16px;
  margin-bottom: 16px;
  border-radius: 12px;
  border: 0;
  background: var(--badge-info-bg);
  color: var(--badge-info-ink);
  font-size: 13.5px;
  font-weight: 500;
}
.split-pane {
  display: grid;
  grid-template-columns: 332px minmax(0, 1fr);
  gap: 18px;
  border: 0;
  background: transparent;
  min-height: 540px;
}
.split-list {
  background: var(--stage);
  border: 0;
  border-radius: 18px;
  padding: 8px;
  overflow-y: auto;
  max-height: 700px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.mail-row {
  display: block;
  padding: 12px 14px;
  border: 0;
  border-radius: 12px;
  transition: background-color 140ms ease;
}
.mail-row:hover { background: var(--surface-hover); }
.mail-row-active { background: var(--surface); box-shadow: var(--sheet-shadow); }
.mail-row-top { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; margin-bottom: 3px; }
.mail-sender { font-size: 13px; font-weight: 600; color: var(--ink); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.mail-date { font-size: 11.5px; color: var(--ink-muted); flex-shrink: 0; }
.mail-subject { font-size: 13.5px; font-weight: 500; color: var(--ink); margin-bottom: 3px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.mail-snippet { font-size: 12.5px; color: var(--ink-muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; margin-bottom: 6px; }
.mail-pills { display: flex; flex-wrap: wrap; gap: 5px; }
.empty-list { padding: 28px 16px; text-align: center; color: var(--ink-muted); font-size: 13px; }

.split-detail {
  background: var(--stage);
  border: 0;
  border-radius: 18px;
  padding: 22px 24px;
  min-width: 0;
}
.detail-title-row { display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }
.detail-title-row h2 { font-size: 18px; }
.detail-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding-top: 8px;
  border: 0;
}
.tag-form { display: inline-flex; align-items: center; gap: 8px; margin: 0; }
.pill-input {
  height: 32px;
  padding: 0 12px;
  border-radius: 9px;
  border: 0;
  background: var(--surface);
  color: var(--ink);
  font-family: inherit;
  font-size: 13px;
  outline: none;
  width: 176px;
  box-shadow: var(--sheet-shadow);
  transition: box-shadow 140ms ease;
}
.pill-input::placeholder { color: var(--ink-muted); }
.pill-input:focus { box-shadow: 0 0 0 2px var(--accent-soft), var(--sheet-shadow); }

/* Calendar View — borderless tonal slots */
.cal-grid { display: grid; grid-template-columns: minmax(0, 1.45fr) minmax(290px, 1fr); gap: 18px; align-items: start; }
.event-time { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; font-weight: 500; color: var(--ink-secondary); }
.event-title { margin: 0 0 4px; font-size: 16px; font-weight: 600; color: var(--ink); }
.event-meta { font-size: 13px; color: var(--ink-muted); }
.event-desc { margin-top: 6px; font-size: 13.5px; color: var(--ink-secondary); }
.fb-window { margin: 0 0 14px; font-size: 13px; }
.slot-list { display: flex; flex-direction: column; gap: 8px; }
.slot-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 10px 14px;
  border: 0;
  border-radius: 11px;
  background: var(--surface);
  box-shadow: var(--sheet-shadow);
  font-size: 13px;
}
.slot-time { font-weight: 500; color: var(--ink); }
.slot-busy { background: var(--surface-subtle); box-shadow: none; border: 0; }
.divider { height: 1px; background: var(--hairline); margin: 18px 0; }
.telemetry-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }

/* Collapsible technical details — calm by default, full transparency on click */
.tech-details, .card-tech {
  font-size: 12.5px;
  color: var(--ink-muted);
}
.tech-details summary, .card-tech summary {
  cursor: pointer;
  list-style: none;
  font-weight: 500;
  padding: 6px 2px;
  user-select: none;
}
.tech-details summary::-webkit-details-marker, .card-tech summary::-webkit-details-marker { display: none; }
.tech-details summary::before, .card-tech summary::before { content: "▸ "; font-size: 11px; }
.tech-details[open] summary::before, .card-tech[open] summary::before { content: "▾ "; }
.card-tech { margin-top: 12px; padding-top: 8px; border-top: 1px solid var(--hairline); }
.card-tech-body { padding: 6px 0 2px; font-size: 12px; }

/* Visual Unified Day Timeline (pure CSS, zero JS) */
.timeline-card { padding: 20px 22px; }
.tl-legend { display: flex; align-items: center; gap: 14px; font-size: 12.5px; color: var(--ink-secondary); }
.tl-leg-item { display: inline-flex; align-items: center; gap: 6px; font-weight: 500; }
.tl-leg-dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; }
.tl-dot-work { background: #2563EB; }
.tl-dot-personal { background: #DC2626; }
.tl-dot-free { background: #10B981; }
.timeline-canvas { position: relative; margin-top: 14px; width: 100%; }
.tl-hour { position: absolute; left: 0; right: 0; display: flex; align-items: center; gap: 12px; transform: translateY(-50%); }
.tl-hour-lbl { width: 44px; font-size: 12px; color: var(--ink-muted); text-align: right; flex-shrink: 0; }
.tl-hour-line { flex: 1; height: 1px; background: var(--hairline); }
.timeline-events { position: absolute; top: 0; bottom: 0; left: 56px; right: 0; }
.tl-block {
  position: absolute;
  left: 4px;
  right: 4px;
  border-radius: 10px;
  padding: 7px 12px;
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 2px;
  overflow: hidden;
}
.tl-block-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.tl-block-title { font-size: 13.5px; font-weight: 600; color: var(--ink); line-height: 1.2; }
.tl-block-meta { font-size: 12px; color: var(--ink-secondary); }
.tl-kind-tag { font-size: 11px; font-weight: 600; padding: 2px 7px; border-radius: 999px; }
.tl-event-work { background: rgba(37, 99, 235, 0.11); border-left: 3.5px solid #2563EB; }
.tl-event-work .tl-kind-tag { background: rgba(37, 99, 235, 0.16); color: #1D4ED8; }
.tl-event-personal { background: rgba(220, 38, 38, 0.10); border-left: 3.5px solid #DC2626; }
.tl-event-personal .tl-kind-tag { background: rgba(220, 38, 38, 0.16); color: #B91C1C; }
.tl-slot-free { background: rgba(16, 185, 129, 0.10); border: 1.5px dashed #10B981; }
.tl-slot-free .tl-block-title { color: #047857; }
[data-theme="dark"] .tl-event-work .tl-kind-tag { color: #93C5FD; }
[data-theme="dark"] .tl-event-personal .tl-kind-tag { color: #FCA5A5; }
[data-theme="dark"] .tl-slot-free .tl-block-title { color: #6EE7B7; }

/* MCP View — borderless chips & code sheets */
.tool-wrap { display: flex; flex-wrap: wrap; gap: 6px; }
.tool-chip {
  font-size: 12px;
  padding: 3px 8px;
  border-radius: 7px;
  background: var(--surface);
  color: var(--ink);
  border: 0;
}
.code-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 18px; margin-top: 22px; }
.code-block {
  margin: 14px 0 0;
  padding: 16px 18px;
  border-radius: 12px;
  background: var(--code-bg);
  color: var(--code-ink);
  border: 0;
  box-shadow: var(--sheet-shadow);
  font-size: 12.5px;
  line-height: 1.6;
  overflow-x: auto;
}

@media (max-width: 1024px) {
  .app-shell { grid-template-columns: 1fr; }
  .sidebar { position: static; height: auto; padding-bottom: 12px; }
  .split-pane, .cal-grid, .code-grid { grid-template-columns: 1fr; }
  .split-list { max-height: 320px; }
  .telemetry-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 720px) {
  .app-header { grid-template-columns: auto 1fr; height: auto; padding: 12px 16px; }
  .top-tabs { display: none; }
  .main-content { padding: 18px 16px 48px; }
  .meta-grid { grid-template-columns: 1fr; }
}
"#;
