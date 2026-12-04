#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::ServerName;
use uuid::Uuid;

use crate::calendar::{CalendarEvent, parse_ics};
pub use crate::calendar::{
    extract_microsoft_graph_next_link, parse_apple_calendar_json, parse_microsoft_graph_events,
};
use crate::config::{
    AccountConfig, CircuitBreakerConfig, DEFAULT_GOOGLE_OAUTH_TOKEN_URL, ProviderPreset,
    is_loopback_host, microsoft_oauth_authorize_url, normalize_and_validate_calendar_url,
    should_bypass_proxy, validate_calendar_feed_url, validate_proxy_url,
};
use crate::sanitize::{
    html_escape, parse_and_sanitize_eml, sanitize_html, sanitize_untrusted_text,
};
use crate::store::{MessageRecord, Store};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SyncError {
    #[error("provider `{provider}` throttled sync (not an auth failure): {message}")]
    Throttled { provider: String, message: String },
    #[error("provider `{provider}` rejected credentials: {message}")]
    AuthFailed { provider: String, message: String },
    #[error("provider `{provider}` calendar is read-only: {message}")]
    ReadOnlyCalendar { provider: String, message: String },
    #[error("daily sync byte budget exceeded ({used_mb} MB / {cap_mb} MB)")]
    BudgetExceeded { used_mb: u64, cap_mb: u64 },
    #[error("circuit breaker open after {consecutive_errors} consecutive errors")]
    CircuitBreakerOpen { consecutive_errors: u32 },
    #[error("protocol error: {0}")]
    Protocol(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImapWireOptions {
    pub send_imap_id: bool,
    pub sasl_ir: bool,
    pub mutf7_folders: bool,
}

impl ImapWireOptions {
    pub fn from_preset(preset: &ProviderPreset) -> Self {
        Self {
            send_imap_id: preset.quirks.requires_imap_id,
            sasl_ir: !preset.quirks.disable_sasl_ir,
            mutf7_folders: preset.quirks.mutf7_folders,
        }
    }
}

/// Builds a non-empty RFC 2971 IMAP ID command required by Coremail (163/126/Aliyun) and QQ Mail
/// to avoid `NO Unsafe Login` rejections.
pub fn build_imap_id_command(tag: &str) -> String {
    format!(
        "{tag} ID (\"name\" \"wardbox\" \"version\" \"{}\" \"vendor\" \"wardbox\")\r\n",
        env!("CARGO_PKG_VERSION")
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImapStatus {
    pub mailbox: String,
    pub messages: Option<u64>,
    pub recent: Option<u64>,
    pub unseen: Option<u64>,
    pub uidnext: Option<u64>,
    pub uidvalidity: Option<u64>,
}

/// Tolerantly parses IMAP `* STATUS <mailbox> (...)` lines, including empty Coremail/QQ
/// replies like `* STATUS "INBOX" ()`.
pub fn parse_tolerant_imap_status(line: &str) -> Result<ImapStatus> {
    let trimmed = line.trim();
    let rest = trimmed
        .strip_prefix("* STATUS ")
        .or_else(|| trimmed.strip_prefix("* status "))
        .ok_or_else(|| anyhow!("not an untagged IMAP STATUS line: `{trimmed}`"))?;

    let open_paren = rest
        .rfind('(')
        .ok_or_else(|| anyhow!("missing `(` in STATUS response: `{trimmed}`"))?;
    let close_paren = rest
        .rfind(')')
        .ok_or_else(|| anyhow!("missing `)` in STATUS response: `{trimmed}`"))?;
    if close_paren < open_paren {
        bail!("malformed parentheses in STATUS response: `{trimmed}`");
    }

    let raw_mailbox = rest[..open_paren].trim().trim_matches('"');
    let mailbox = decode_mutf7(raw_mailbox).unwrap_or_else(|_| raw_mailbox.to_string());
    let inner = rest[open_paren + 1..close_paren].trim();

    let mut status = ImapStatus {
        mailbox,
        messages: None,
        recent: None,
        unseen: None,
        uidnext: None,
        uidvalidity: None,
    };

    if inner.is_empty() {
        return Ok(status);
    }

    let mut tokens = inner.split_whitespace();
    while let (Some(key), Some(val_str)) = (tokens.next(), tokens.next()) {
        if let Ok(val) = val_str.parse::<u64>() {
            match key.to_ascii_uppercase().as_str() {
                "MESSAGES" => status.messages = Some(val),
                "RECENT" => status.recent = Some(val),
                "UNSEEN" => status.unseen = Some(val),
                "UIDNEXT" => status.uidnext = Some(val),
                "UIDVALIDITY" => status.uidvalidity = Some(val),
                _ => {}
            }
        }
    }

    Ok(status)
}

/// Classifies provider IMAP errors so bandwidth/fetch-volume throttling (e.g. QQ/Gmail/iCloud)
/// is NEVER misclassified as an authentication failure.
pub fn classify_imap_error(provider: &str, server_reply: &str) -> SyncError {
    let lower = server_reply.to_ascii_lowercase();
    if lower.contains("fetch volume limit exceed")
        || lower.contains("bandwidth")
        || lower.contains("over quota")
        || lower.contains("rate limit")
        || lower.contains("throttl")
        || lower.contains("too many connections")
        || lower.contains("503")
        || lower.contains("429")
    {
        return SyncError::Throttled {
            provider: provider.to_string(),
            message: server_reply.trim().to_string(),
        };
    }
    if lower.contains("authenticationfailed")
        || lower.contains("invalid credentials")
        || lower.contains("login failed")
        || lower.contains("unsafe login")
        || lower.contains("bad username or password")
    {
        return SyncError::AuthFailed {
            provider: provider.to_string(),
            message: server_reply.trim().to_string(),
        };
    }
    SyncError::Protocol(server_reply.trim().to_string())
}

/// Decodes RFC 3501 Modified UTF-7 (`mUTF-7`) IMAP mailbox names (e.g. `&XfJT0ZAB-` -> `已发送`).
pub fn decode_mutf7(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'&' {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let start = i + 1;
        let end = bytes[start..]
            .iter()
            .position(|&b| b == b'-')
            .map(|off| start + off)
            .ok_or_else(|| anyhow!("unterminated mUTF-7 shift sequence in `{input}`"))?;

        if start == end {
            // `&-` represents a literal `&`
            out.push('&');
        } else {
            let mut b64: String = input[start..end].replace(',', "/");
            while !b64.len().is_multiple_of(4) {
                b64.push('=');
            }
            let decoded_bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .with_context(|| format!("invalid mUTF-7 base64 segment in `{input}`"))?;
            let units: Vec<u16> = decoded_bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            let decoded_str = String::from_utf16(&units)
                .with_context(|| format!("invalid UTF-16BE in mUTF-7 `{input}`"))?;
            out.push_str(&decoded_str);
        }
        i = end + 1;
    }

    Ok(out)
}

/// Maps IMAP `SPECIAL-USE` attributes and decoded Chinese/English folder names to canonical folders.
pub fn map_special_use_folder(raw_name: &str, special_use_attrs: &[&str]) -> String {
    for attr in special_use_attrs {
        match attr.trim().to_ascii_lowercase().as_str() {
            "\\sent" => return "Sent".to_string(),
            "\\drafts" => return "Drafts".to_string(),
            "\\trash" => return "Trash".to_string(),
            "\\junk" => return "Junk".to_string(),
            "\\archive" => return "Archive".to_string(),
            "\\inbox" => return "INBOX".to_string(),
            _ => {}
        }
    }
    let decoded = decode_mutf7(raw_name).unwrap_or_else(|_| raw_name.to_string());
    match decoded.trim() {
        "INBOX" | "Inbox" | "收件箱" => "INBOX".to_string(),
        "已发送" | "Sent" | "Sent Messages" | "Sent Items" | "[Gmail]/Sent Mail" => {
            "Sent".to_string()
        }
        "草稿箱" | "草稿" | "Drafts" | "[Gmail]/Drafts" => "Drafts".to_string(),
        "已删除" | "Deleted Messages" | "Trash" | "[Gmail]/Trash" => "Trash".to_string(),
        "垃圾邮件" | "Junk" | "Spam" | "[Gmail]/Spam" => "Junk".to_string(),
        "归档" | "Archive" | "[Gmail]/All Mail" => "Archive".to_string(),
        other => other.to_string(),
    }
}

/// Tracks daily sync byte budgets and circuit-breaker error thresholds per account.
#[derive(Debug, Clone)]
pub struct SyncGuard {
    pub daily_cap_bytes: u64,
    pub used_bytes: u64,
    pub consecutive_errors: u32,
    pub breaker: CircuitBreakerConfig,
}

/// Alias for `SyncGuard` highlighting daily byte budget enforcement.
pub type SyncBudgetGuard = SyncGuard;

impl SyncGuard {
    pub fn new(daily_sync_mb: u64, breaker: CircuitBreakerConfig) -> Self {
        Self {
            daily_cap_bytes: daily_sync_mb.saturating_mul(1024 * 1024),
            used_bytes: 0,
            consecutive_errors: 0,
            breaker,
        }
    }

    pub fn record_bytes(&mut self, bytes: u64) -> std::result::Result<(), SyncError> {
        self.used_bytes = self.used_bytes.saturating_add(bytes);
        if self.used_bytes > self.daily_cap_bytes {
            return Err(SyncError::BudgetExceeded {
                used_mb: self.used_bytes / (1024 * 1024),
                cap_mb: self.daily_cap_bytes / (1024 * 1024),
            });
        }
        Ok(())
    }

    pub fn record_success(&mut self) {
        self.consecutive_errors = 0;
    }

    pub fn record_error(&mut self) -> std::result::Result<(), SyncError> {
        self.consecutive_errors = self.consecutive_errors.saturating_add(1);
        if self.consecutive_errors >= self.breaker.max_consecutive_errors {
            return Err(SyncError::CircuitBreakerOpen {
                consecutive_errors: self.consecutive_errors,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpRedirectPolicyMode {
    Default,
    CalendarFeed,
    SameOriginCalendar,
}

fn url_is_loopback(url: &reqwest::Url) -> bool {
    url.host_str().is_some_and(is_loopback_host)
}

fn url_origin_key(url: &reqwest::Url) -> (String, String, Option<u16>) {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url
        .host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let port = url.port_or_known_default();
    (scheme, host, port)
}

pub(crate) fn validate_calendar_redirect_hop(
    previous: &[reqwest::Url],
    next: &reqwest::Url,
    same_origin_only: bool,
) -> Result<()> {
    if previous.len() >= 5 {
        bail!("calendar request exceeded 5 redirects");
    }
    validate_calendar_feed_url(next.as_str())
        .map_err(|err| anyhow!("blocked calendar redirect: {err}"))?;

    for prev in previous {
        if prev.scheme().eq_ignore_ascii_case("https")
            && !next.scheme().eq_ignore_ascii_case("https")
        {
            bail!("blocked calendar redirect: HTTPS-to-HTTP downgrade from `{prev}` to `{next}`");
        }
        if !url_is_loopback(prev) && url_is_loopback(next) {
            bail!("blocked calendar redirect: remote-to-loopback pivot from `{prev}` to `{next}`");
        }
    }

    if same_origin_only
        && let Some(origin) = previous.first()
        && url_origin_key(origin) != url_origin_key(next)
    {
        bail!("blocked cross-origin calendar redirect from `{origin}` to `{next}`");
    }

    Ok(())
}

/// Builds a `reqwest::Client` configured with optional per-account `socks5h://`/`socks5://`/`http://`
/// proxy while ALWAYS bypassing loopback (`127.0.0.1`, `localhost`, `::1`) for OAuth callbacks.
pub fn build_http_client(proxy_url: Option<&str>) -> Result<reqwest::Client> {
    build_http_client_inner(proxy_url, HttpRedirectPolicyMode::Default)
}

/// Same proxy + loopback bypass behavior as `build_http_client`, plus a custom redirect policy
/// (max 5 hops) that validates every redirect target through `validate_calendar_feed_url`,
/// blocks `https -> http` downgrades, and blocks non-loopback -> loopback pivots.
pub fn build_calendar_http_client(proxy_url: Option<&str>) -> Result<reqwest::Client> {
    build_http_client_inner(proxy_url, HttpRedirectPolicyMode::CalendarFeed)
}

/// Same SSRF-hardened calendar client as `build_calendar_http_client`, plus strict same-origin
/// redirect pinning (`scheme`, `host`, and `port` must match the initial request URL) for
/// authenticated Microsoft Graph and CalDAV sync.
pub fn build_same_origin_calendar_http_client(proxy_url: Option<&str>) -> Result<reqwest::Client> {
    build_http_client_inner(proxy_url, HttpRedirectPolicyMode::SameOriginCalendar)
}

fn build_http_client_inner(
    proxy_url: Option<&str>,
    redirect_mode: HttpRedirectPolicyMode,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent(format!("wardbox/{}", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(30));

    match redirect_mode {
        HttpRedirectPolicyMode::Default => {}
        HttpRedirectPolicyMode::CalendarFeed | HttpRedirectPolicyMode::SameOriginCalendar => {
            let same_origin_only = redirect_mode == HttpRedirectPolicyMode::SameOriginCalendar;
            builder = builder.redirect(reqwest::redirect::Policy::custom(move |attempt| {
                if let Err(err) = validate_calendar_redirect_hop(
                    attempt.previous(),
                    attempt.url(),
                    same_origin_only,
                ) {
                    return attempt.error(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        err.to_string(),
                    ));
                }
                attempt.follow()
            }));
        }
    }

    if let Some(raw_proxy) = proxy_url {
        validate_proxy_url(raw_proxy)?;
        let no_proxy = reqwest::NoProxy::from_string("localhost,127.0.0.1,::1");
        let proxy = reqwest::Proxy::all(raw_proxy)
            .with_context(|| format!("failed to configure proxy `{raw_proxy}`"))?
            .no_proxy(no_proxy);
        builder = builder.proxy(proxy);
    }

    builder.build().context("failed to build HTTP client")
}

/// Streams an HTTP response body chunk-by-chunk, enforcing `SyncBudgetGuard` on every chunk
/// so chunked responses without `Content-Length` cannot exhaust memory before hitting the budget.
async fn read_response_text_with_budget(
    mut resp: reqwest::Response,
    guard: &mut SyncBudgetGuard,
    context_label: &str,
) -> Result<String> {
    if let Some(cl) = resp.content_length()
        && guard.used_bytes.saturating_add(cl) > guard.daily_cap_bytes
    {
        return Err(anyhow!(
            SyncError::BudgetExceeded {
                used_mb: guard.used_bytes.saturating_add(cl) / (1024 * 1024),
                cap_mb: guard.daily_cap_bytes / (1024 * 1024),
            }
            .to_string()
        ));
    }

    let initial_cap = resp
        .content_length()
        .map(|cl| cl.min(64 * 1024) as usize)
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("failed reading {context_label} response body"))?
    {
        guard
            .record_bytes(chunk.len() as u64)
            .map_err(|e| anyhow!(e.to_string()))?;
        buf.extend_from_slice(&chunk);
    }

    Ok(String::from_utf8(buf)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// Reads at most `max_bytes` from an HTTP error response body for diagnostics without risking OOM.
async fn read_error_snippet(mut resp: reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    while buf.len() < max_bytes {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = max_bytes - buf.len();
                let take = chunk.len().min(remaining);
                buf.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    break;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Fetches a JMAP Session resource (`RFC 8620`) over the per-account proxied HTTP client.
pub async fn fetch_jmap_session(
    client: &reqwest::Client,
    jmap_url: &str,
    bearer_token: &SecretString,
) -> Result<serde_json::Value> {
    let resp = client
        .get(jmap_url)
        .bearer_auth(bearer_token.expose_secret())
        .send()
        .await
        .with_context(|| format!("JMAP session request to `{jmap_url}` failed"))?;
    if !resp.status().is_success() {
        bail!(
            "JMAP session endpoint `{jmap_url}` returned HTTP {}",
            resp.status()
        );
    }
    resp.json::<serde_json::Value>()
        .await
        .context("failed to parse JMAP session JSON")
}

/// Authentication mode for CalDAV requests (Basic app-password or OAuth2 Bearer token).
#[derive(Clone, Copy)]
pub enum CalDavAuth<'a> {
    Basic {
        username: &'a str,
        password: &'a SecretString,
    },
    Bearer(&'a SecretString),
}

impl fmt::Debug for CalDavAuth<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Basic { username, .. } => f
                .debug_struct("CalDavAuth::Basic")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Bearer(_) => f
                .debug_tuple("CalDavAuth::Bearer")
                .field(&"[REDACTED]")
                .finish(),
        }
    }
}

fn apply_caldav_auth(
    req: reqwest::RequestBuilder,
    auth: CalDavAuth<'_>,
) -> reqwest::RequestBuilder {
    match auth {
        CalDavAuth::Basic { username, password } => {
            req.basic_auth(username, Some(password.expose_secret()))
        }
        CalDavAuth::Bearer(token) => req.bearer_auth(token.expose_secret()),
    }
}

/// Executes a CalDAV `PROPFIND` (Depth: 1) over the per-account proxied HTTP client using Basic auth.
pub async fn caldav_propfind(
    client: &reqwest::Client,
    caldav_url: &str,
    username: &str,
    password: &SecretString,
    guard: &mut SyncBudgetGuard,
) -> Result<String> {
    caldav_propfind_with_auth(
        client,
        caldav_url,
        CalDavAuth::Basic { username, password },
        guard,
    )
    .await
}

/// Executes a CalDAV `PROPFIND` (Depth: 1) with either Basic or OAuth2 Bearer authentication.
pub async fn caldav_propfind_with_auth(
    client: &reqwest::Client,
    caldav_url: &str,
    auth: CalDavAuth<'_>,
    guard: &mut SyncBudgetGuard,
) -> Result<String> {
    let normalized = normalize_and_validate_calendar_url(caldav_url)?;
    let method = reqwest::Method::from_bytes(b"PROPFIND")?;
    let body = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop>
    <d:displayname/>
    <d:resourcetype/>
    <c:supported-calendar-component-set/>
  </d:prop>
</d:propfind>"#;

    let mut headers = HeaderMap::new();
    headers.insert("Depth", HeaderValue::from_static("1"));
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );

    let resp = apply_caldav_auth(client.request(method, &normalized), auth)
        .headers(headers)
        .body(body)
        .send()
        .await
        .with_context(|| format!("CalDAV PROPFIND to `{normalized}` failed"))?;
    if !resp.status().is_success() && resp.status().as_u16() != 207 {
        bail!("CalDAV PROPFIND returned HTTP {}", resp.status());
    }
    read_response_text_with_budget(resp, guard, "CalDAV PROPFIND").await
}

/// Executes a CalDAV `REPORT` (`calendar-query`) using Basic auth and parses embedded `.ics` blocks.
#[allow(clippy::too_many_arguments)]
pub async fn caldav_report_vevents(
    client: &reqwest::Client,
    caldav_url: &str,
    calendar_id: &str,
    username: &str,
    password: &SecretString,
    start_utc: DateTime<Utc>,
    end_utc: DateTime<Utc>,
    guard: &mut SyncBudgetGuard,
) -> Result<Vec<CalendarEvent>> {
    caldav_report_vevents_with_auth(
        client,
        caldav_url,
        calendar_id,
        Some(username),
        CalDavAuth::Basic { username, password },
        start_utc,
        end_utc,
        guard,
    )
    .await
}

/// Executes a CalDAV `REPORT` (`calendar-query`) with Basic or OAuth2 Bearer auth and parses
/// embedded `.ics` `calendar-data` blocks.
#[allow(clippy::too_many_arguments)]
pub async fn caldav_report_vevents_with_auth(
    client: &reqwest::Client,
    caldav_url: &str,
    calendar_id: &str,
    owner_email: Option<&str>,
    auth: CalDavAuth<'_>,
    start_utc: DateTime<Utc>,
    end_utc: DateTime<Utc>,
    guard: &mut SyncBudgetGuard,
) -> Result<Vec<CalendarEvent>> {
    let normalized = normalize_and_validate_calendar_url(caldav_url)?;
    let method = reqwest::Method::from_bytes(b"REPORT")?;
    let start_s = start_utc.format("%Y%m%dT%H%M%SZ");
    let end_s = end_utc.format("%Y%m%dT%H%M%SZ");
    let body = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop><d:getetag/><c:calendar-data/></d:prop>
  <c:filter>
    <c:comp-filter name="VCALENDAR">
      <c:comp-filter name="VEVENT">
        <c:time-range start="{start_s}" end="{end_s}"/>
      </c:comp-filter>
    </c:comp-filter>
  </c:filter>
</c:calendar-query>"#
    );

    let mut headers = HeaderMap::new();
    headers.insert("Depth", HeaderValue::from_static("1"));
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    let _ = AUTHORIZATION;

    let resp = apply_caldav_auth(client.request(method, &normalized), auth)
        .headers(headers)
        .body(body)
        .send()
        .await
        .with_context(|| format!("CalDAV REPORT to `{normalized}` failed"))?;
    if !resp.status().is_success() && resp.status().as_u16() != 207 {
        bail!("CalDAV REPORT returned HTTP {}", resp.status());
    }
    let xml = read_response_text_with_budget(resp, guard, "CalDAV REPORT").await?;
    extract_events_from_caldav_xml(&xml, calendar_id, owner_email)
}

/// Single-pass XML entity decoder for CalDAV `<calendar-data>` text nodes.
/// Decodes standard XML named entities (`&lt;`, `&gt;`, `&amp;`, `&quot;`, `&apos;`) and
/// numeric character references (`&#13;`, `&#xD;`, `&#x0D;`, `&#10;`, `&#xA;`, etc.) without
/// double-decoding `&amp;#13;`.
fn decode_xml_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        let Some(semi_idx) = after_amp.find(';') else {
            out.push('&');
            rest = after_amp;
            continue;
        };
        let entity = &after_amp[..semi_idx];
        let decoded = match entity {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                let hex = &entity[2..];
                if !hex.is_empty() && hex.len() <= 8 {
                    u32::from_str_radix(hex, 16)
                        .ok()
                        .filter(|&cp| cp != 0)
                        .and_then(char::from_u32)
                } else {
                    None
                }
            }
            _ if entity.starts_with('#') => {
                let dec = &entity[1..];
                if !dec.is_empty() && dec.len() <= 10 {
                    dec.parse::<u32>()
                        .ok()
                        .filter(|&cp| cp != 0)
                        .and_then(char::from_u32)
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after_amp[semi_idx + 1..];
        } else {
            out.push('&');
            rest = after_amp;
        }
    }
    out.push_str(rest);
    out
}

/// Extracts `BEGIN:VCALENDAR ... END:VCALENDAR` payloads from a CalDAV multistatus XML response.
pub fn extract_events_from_caldav_xml(
    xml: &str,
    calendar_id: &str,
    owner_email: Option<&str>,
) -> Result<Vec<CalendarEvent>> {
    let mut events = Vec::new();
    let mut cursor = xml;
    while let Some(start) = cursor.find("BEGIN:VCALENDAR") {
        let in_cdata = cursor[..start].trim_end().ends_with("<![CDATA[");
        let slice = &cursor[start..];
        let Some(end_rel) = slice.find("END:VCALENDAR") else {
            break;
        };
        let end = end_rel + "END:VCALENDAR".len();
        let ics_raw = if in_cdata {
            slice[..end].to_string()
        } else {
            decode_xml_entities(&slice[..end])
        };
        events.extend(parse_ics(&ics_raw, calendar_id, owner_email)?);
        cursor = &slice[end..];
    }
    Ok(events)
}

/// Guards remote CalDAV writes against read-only providers such as Feishu/Lark.
pub fn ensure_caldav_writable(preset: &ProviderPreset) -> std::result::Result<(), SyncError> {
    if preset.quirks.caldav_read_only {
        return Err(SyncError::ReadOnlyCalendar {
            provider: preset.id.to_string(),
            message: preset
                .quirks
                .caldav_warning
                .unwrap_or("provider CalDAV endpoint is read-only")
                .to_string(),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub emails_imported: usize,
    pub events_imported: usize,
    pub alerts_caught: usize,
    pub files_scanned: usize,
}

/// Imports local `.eml` and/or `.ics` files (or a directory tree) into the local Turso store,
/// running the full CJK MIME decoder, HTML/Unicode sanitizer, and RFC 5545 parser.
pub async fn import_path_into_store(
    store: &Store,
    path: &Path,
    kind_override: Option<&str>,
    account_id: &str,
) -> Result<ImportReport> {
    let mut report = ImportReport {
        emails_imported: 0,
        events_imported: 0,
        alerts_caught: 0,
        files_scanned: 0,
    };

    let mut stack = vec![path.to_path_buf()];
    while let Some(current) = stack.pop() {
        if current.is_dir() {
            let mut entries: Vec<_> = fs::read_dir(&current)?
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .collect();
            entries.sort();
            // Push in reverse so lexicographically smallest is popped first.
            for child in entries.into_iter().rev() {
                stack.push(child);
            }
            continue;
        }

        let ext = current
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase());
        let kind = kind_override
            .map(|k| k.to_ascii_lowercase())
            .or(ext)
            .unwrap_or_default();

        match kind.as_str() {
            "eml" | "mail" | "msg" => {
                report.files_scanned += 1;
                let raw = fs::read(&current)
                    .with_context(|| format!("failed to read EML file {}", current.display()))?;
                let parsed = parse_and_sanitize_eml(&raw)?;
                let thread_id = parsed
                    .in_reply_to
                    .clone()
                    .unwrap_or_else(|| parsed.message_id.clone());
                report.alerts_caught += parsed.sanitized.alerts.len();
                store
                    .insert_message(&MessageRecord {
                        id: parsed.message_id,
                        thread_id,
                        account_id: account_id.to_string(),
                        folder: "INBOX".to_string(),
                        subject: parsed.subject,
                        sender: parsed.from,
                        recipients: parsed.to,
                        date_iso: parsed.date_iso,
                        visible_text: parsed.sanitized.visible_text,
                        framed_text: parsed.sanitized.framed_text,
                        safe_html: parsed.safe_html,
                        alerts: parsed.sanitized.alerts,
                        tags: vec!["imported".to_string()],
                        is_read: false,
                        is_archived: false,
                    })
                    .await?;
                report.emails_imported += 1;
            }
            "ics" | "ical" => {
                report.files_scanned += 1;
                let raw = fs::read_to_string(&current)
                    .with_context(|| format!("failed to read ICS file {}", current.display()))?;
                let events = parse_ics(&raw, account_id, None)?;
                for ev in events {
                    report.alerts_caught += ev.alerts.len();
                    store.upsert_calendar_event(&ev).await?;
                    report.events_imported += 1;
                }
            }
            _ => {}
        }
    }

    Ok(report)
}

pub const DEFAULT_GOOGLE_OAUTH_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const DEFAULT_GOOGLE_OAUTH_SCOPES: &[&str] = &[
    "https://mail.google.com/",
    "https://www.googleapis.com/auth/calendar",
];
pub const DEFAULT_MICROSOFT_OAUTH_AUTH_URL_TEMPLATE: &str =
    "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize";
pub const DEFAULT_MICROSOFT_OAUTH_SCOPES: &[&str] = &["Calendars.ReadWrite", "offline_access"];

#[derive(Clone, Serialize, Deserialize)]
pub struct OAuthTokens {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

impl fmt::Debug for OAuthTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokens")
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_in", &self.expires_in)
            .field("token_type", &self.token_type)
            .field("scope", &self.scope)
            .finish()
    }
}

/// Generates a PKCE `(code_verifier, code_challenge)` pair using S256 (RFC 7636).
pub fn generate_pkce_verifier_and_challenge() -> (String, String) {
    let mut raw = [0u8; 32];
    raw[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    raw[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    let challenge = pkce_s256_challenge(&verifier);
    (verifier, challenge)
}

/// Computes the RFC 7636 PKCE `S256` code challenge for a given verifier.
pub fn pkce_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode_query(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(val) = u8::from_str_radix(hex_str, 16)
                {
                    out.push(val);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Builds a Google BYO OAuth 2.0 authorization URL with PKCE S256 and offline refresh-token access.
pub fn build_google_oauth_authorize_url(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
) -> String {
    build_google_oauth_authorize_url_with_scopes(
        client_id,
        redirect_uri,
        state,
        code_challenge,
        DEFAULT_GOOGLE_OAUTH_SCOPES,
    )
}

/// Builds a Google BYO OAuth 2.0 authorization URL with explicit scopes and PKCE S256.
pub fn build_google_oauth_authorize_url_with_scopes(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    scopes: &[&str],
) -> String {
    let scope_str = if scopes.is_empty() {
        DEFAULT_GOOGLE_OAUTH_SCOPES.join(" ")
    } else {
        scopes.join(" ")
    };
    format!(
        "{DEFAULT_GOOGLE_OAUTH_AUTH_URL}?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}&code_challenge={}&code_challenge_method=S256&access_type=offline&prompt=consent",
        percent_encode_query(client_id),
        percent_encode_query(redirect_uri),
        percent_encode_query(&scope_str),
        percent_encode_query(state),
        percent_encode_query(code_challenge),
    )
}

/// Builds a Microsoft Entra ID BYO OAuth 2.0 authorization URL with PKCE S256 and tenant validation.
pub fn build_microsoft_oauth_authorize_url(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    tenant: &str,
    scopes: &[&str],
) -> Result<String> {
    let base_url = microsoft_oauth_authorize_url(tenant)?;
    Ok(build_microsoft_oauth_authorize_url_with_base(
        &base_url,
        client_id,
        redirect_uri,
        state,
        code_challenge,
        scopes,
    ))
}

fn build_microsoft_oauth_authorize_url_with_base(
    base_url: &str,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    scopes: &[&str],
) -> String {
    let scope_str = if scopes.is_empty() {
        DEFAULT_MICROSOFT_OAUTH_SCOPES.join(" ")
    } else {
        scopes.join(" ")
    };
    format!(
        "{base_url}?client_id={}&redirect_uri={}&response_type=code&response_mode=query&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        percent_encode_query(client_id),
        percent_encode_query(redirect_uri),
        percent_encode_query(&scope_str),
        percent_encode_query(state),
        percent_encode_query(code_challenge),
    )
}

/// Encodes the SASL `XOAUTH2` client response (`user=<email>\x01auth=Bearer <token>\x01\x01`).
pub fn build_xoauth2_initial_response(email: &str, access_token: &str) -> String {
    let payload = format!("user={email}\x01auth=Bearer {access_token}\x01\x01");
    base64::engine::general_purpose::STANDARD.encode(payload.as_bytes())
}

/// Exchanges a stored OAuth2 refresh token for a fresh short-lived access token.
pub async fn exchange_oauth_refresh_token(
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
    token_url: Option<&str>,
    proxy_url: Option<&str>,
) -> Result<OAuthTokens> {
    exchange_oauth_refresh_token_with_optional_secret(
        client_id,
        Some(client_secret),
        refresh_token,
        None,
        token_url,
        proxy_url,
    )
    .await
}

/// Exchanges an OAuth2 refresh token with optional `client_secret` (omitted for public PKCE
/// clients such as Microsoft Entra Desktop apps) and optional `scope`.
pub async fn exchange_oauth_refresh_token_with_optional_secret(
    client_id: &str,
    client_secret: Option<&str>,
    refresh_token: &str,
    scope: Option<&str>,
    token_url: Option<&str>,
    proxy_url: Option<&str>,
) -> Result<OAuthTokens> {
    let endpoint = token_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_GOOGLE_OAUTH_TOKEN_URL);
    let client = build_http_client(proxy_url)?;
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("client_id", client_id),
        ("refresh_token", refresh_token),
    ];
    if let Some(secret) = client_secret.filter(|s| !s.trim().is_empty()) {
        form.push(("client_secret", secret));
    }
    if let Some(sc) = scope.filter(|s| !s.trim().is_empty()) {
        form.push(("scope", sc));
    }
    let resp = client
        .post(endpoint)
        .form(&form)
        .send()
        .await
        .with_context(|| format!("OAuth2 refresh token request to `{endpoint}` failed"))?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("OAuth2 refresh token exchange failed with HTTP {status}: {body}");
    }
    let tokens: OAuthTokens = serde_json::from_str(&body)
        .with_context(|| format!("failed to parse OAuth2 token response from `{endpoint}`"))?;
    if tokens.access_token.trim().is_empty() {
        bail!("OAuth2 token endpoint `{endpoint}` returned empty access_token");
    }
    Ok(tokens)
}

/// Exchanges an OAuth2 authorization code (with PKCE `code_verifier`) for access + refresh tokens.
pub async fn exchange_oauth_authorization_code(
    client_id: &str,
    client_secret: &str,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
    token_url: Option<&str>,
    proxy_url: Option<&str>,
) -> Result<OAuthTokens> {
    exchange_oauth_authorization_code_with_optional_secret(
        client_id,
        Some(client_secret),
        code,
        code_verifier,
        redirect_uri,
        None,
        token_url,
        proxy_url,
    )
    .await
}

/// Exchanges an OAuth2 authorization code (with PKCE `code_verifier`) where `client_secret`
/// and `scope` are optional (supporting both confidential Google Desktop and public Entra PKCE clients).
#[allow(clippy::too_many_arguments)]
pub async fn exchange_oauth_authorization_code_with_optional_secret(
    client_id: &str,
    client_secret: Option<&str>,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
    scope: Option<&str>,
    token_url: Option<&str>,
    proxy_url: Option<&str>,
) -> Result<OAuthTokens> {
    let endpoint = token_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_GOOGLE_OAUTH_TOKEN_URL);
    let client = build_http_client(proxy_url)?;
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("client_id", client_id),
        ("code", code),
        ("code_verifier", code_verifier),
        ("redirect_uri", redirect_uri),
    ];
    if let Some(secret) = client_secret.filter(|s| !s.trim().is_empty()) {
        form.push(("client_secret", secret));
    }
    if let Some(sc) = scope.filter(|s| !s.trim().is_empty()) {
        form.push(("scope", sc));
    }
    let resp = client
        .post(endpoint)
        .form(&form)
        .send()
        .await
        .with_context(|| format!("OAuth2 code exchange request to `{endpoint}` failed"))?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("OAuth2 authorization code exchange failed with HTTP {status}: {body}");
    }
    let tokens: OAuthTokens = serde_json::from_str(&body)
        .with_context(|| format!("failed to parse OAuth2 token response from `{endpoint}`"))?;
    if tokens.access_token.trim().is_empty() {
        bail!("OAuth2 token endpoint `{endpoint}` returned empty access_token");
    }
    Ok(tokens)
}

/// Resolves a short-lived OAuth2 bearer access token for an account when either
/// `oauth_refresh_token_ref` (exchanged at `account.resolved_oauth_token_url()`)
/// or `oauth_access_token_ref` (resolved directly) is configured.
pub async fn resolve_account_oauth_bearer(
    account: &AccountConfig,
    fnox_config: Option<&Path>,
    scope: Option<&str>,
) -> Result<Option<SecretString>> {
    if let Some(creds) = account.resolve_oauth_creds_optional_secret(fnox_config)? {
        let token_url = account.resolved_oauth_token_url()?;
        let tokens = exchange_oauth_refresh_token_with_optional_secret(
            creds.client_id.expose_secret(),
            creds
                .client_secret
                .as_ref()
                .map(ExposeSecret::expose_secret),
            creds.refresh_token.expose_secret(),
            scope,
            Some(&token_url),
            account.proxy_url.as_deref(),
        )
        .await?;
        return Ok(Some(SecretString::from(tokens.access_token)));
    }
    account.resolve_oauth_access_token_with_fnox_config(fnox_config)
}

/// Runs a BYO Google OAuth 2.0 loopback PKCE authorization flow on `127.0.0.1:0`,
/// bypassing any external proxy for the loopback listener and exchanging the returned code.
pub async fn run_google_oauth_loopback(
    client_id: &str,
    client_secret: &str,
    scopes: &[&str],
    open_browser: bool,
) -> Result<OAuthTokens> {
    run_google_oauth_loopback_with_token_url(
        client_id,
        client_secret,
        scopes,
        open_browser,
        None,
        None,
    )
    .await
}

/// Same as `run_google_oauth_loopback`, with configurable `token_url` and `proxy_url`.
pub async fn run_google_oauth_loopback_with_token_url(
    client_id: &str,
    client_secret: &str,
    scopes: &[&str],
    open_browser: bool,
    token_url: Option<&str>,
    proxy_url: Option<&str>,
) -> Result<OAuthTokens> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("failed binding loopback OAuth callback listener on 127.0.0.1:0")?;
    let local_addr = listener.local_addr()?;
    let redirect_uri = format!("http://127.0.0.1:{}/callback", local_addr.port());
    let state = Uuid::new_v4().to_string();
    let (verifier, challenge) = generate_pkce_verifier_and_challenge();
    let auth_url = build_google_oauth_authorize_url_with_scopes(
        client_id,
        &redirect_uri,
        &state,
        &challenge,
        scopes,
    );

    eprintln!("Open this URL in your browser to authorize your BYO Google OAuth client:");
    eprintln!("  {auth_url}");
    eprintln!("Listening for loopback callback on {redirect_uri} ...");

    if open_browser {
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("open").arg(&auth_url).spawn();
        }
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("xdg-open")
                .arg(&auth_url)
                .spawn();
        }
    }

    let (code, returned_state) = accept_oauth_loopback_callback(&listener).await?;
    if returned_state != state {
        bail!("OAuth2 loopback callback state mismatch (possible CSRF); aborting token exchange");
    }

    exchange_oauth_authorization_code(
        client_id,
        client_secret,
        &code,
        &verifier,
        &redirect_uri,
        token_url,
        proxy_url,
    )
    .await
}

/// Runs a BYO Microsoft Entra ID OAuth 2.0 loopback PKCE authorization flow on `127.0.0.1:0`.
pub async fn run_microsoft_oauth_loopback(
    client_id: &str,
    client_secret: Option<&str>,
    tenant: &str,
    scopes: &[&str],
    open_browser: bool,
) -> Result<OAuthTokens> {
    run_microsoft_oauth_loopback_with_urls(
        client_id,
        client_secret,
        tenant,
        scopes,
        open_browser,
        None,
        None,
        None,
    )
    .await
}

/// Same as `run_microsoft_oauth_loopback`, with configurable auth/token URL overrides and proxy.
#[allow(clippy::too_many_arguments)]
pub async fn run_microsoft_oauth_loopback_with_urls(
    client_id: &str,
    client_secret: Option<&str>,
    tenant: &str,
    scopes: &[&str],
    open_browser: bool,
    auth_url_override: Option<&str>,
    token_url_override: Option<&str>,
    proxy_url: Option<&str>,
) -> Result<OAuthTokens> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("failed binding loopback OAuth callback listener on 127.0.0.1:0")?;
    run_microsoft_oauth_loopback_on_listener(
        listener,
        client_id,
        client_secret,
        tenant,
        scopes,
        open_browser,
        auth_url_override,
        token_url_override,
        proxy_url,
        None,
    )
    .await
}

/// Drives the Microsoft Entra ID OAuth 2.0 loopback PKCE flow on an already-bound `TcpListener`
/// (used by both production loopback CLI and deterministic integration tests).
#[allow(clippy::too_many_arguments)]
pub async fn run_microsoft_oauth_loopback_on_listener(
    listener: TcpListener,
    client_id: &str,
    client_secret: Option<&str>,
    tenant: &str,
    scopes: &[&str],
    open_browser: bool,
    auth_url_override: Option<&str>,
    token_url_override: Option<&str>,
    proxy_url: Option<&str>,
    auth_url_tx: Option<tokio::sync::oneshot::Sender<String>>,
) -> Result<OAuthTokens> {
    let local_addr = listener.local_addr()?;
    let redirect_uri = format!("http://127.0.0.1:{}/callback", local_addr.port());
    let state = Uuid::new_v4().to_string();
    let (verifier, challenge) = generate_pkce_verifier_and_challenge();
    let auth_url = match auth_url_override.filter(|s| !s.trim().is_empty()) {
        Some(base) => build_microsoft_oauth_authorize_url_with_base(
            base,
            client_id,
            &redirect_uri,
            &state,
            &challenge,
            scopes,
        ),
        None => build_microsoft_oauth_authorize_url(
            client_id,
            &redirect_uri,
            &state,
            &challenge,
            tenant,
            scopes,
        )?,
    };

    if let Some(tx) = auth_url_tx {
        let _ = tx.send(auth_url.clone());
    }

    eprintln!("Open this URL in your browser to authorize your BYO Microsoft Entra client:");
    eprintln!("  {auth_url}");
    eprintln!("Listening for loopback callback on {redirect_uri} ...");

    if open_browser {
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("open").arg(&auth_url).spawn();
        }
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("xdg-open")
                .arg(&auth_url)
                .spawn();
        }
    }

    let (code, returned_state) = accept_oauth_loopback_callback(&listener).await?;
    if returned_state != state {
        bail!("OAuth2 loopback callback state mismatch (possible CSRF); aborting token exchange");
    }

    let resolved_token_url = match token_url_override.filter(|s| !s.trim().is_empty()) {
        Some(u) => u.to_string(),
        None => crate::config::microsoft_oauth_token_url(tenant)?,
    };
    let scope_str = if scopes.is_empty() {
        DEFAULT_MICROSOFT_OAUTH_SCOPES.join(" ")
    } else {
        scopes.join(" ")
    };

    exchange_oauth_authorization_code_with_optional_secret(
        client_id,
        client_secret,
        &code,
        &verifier,
        &redirect_uri,
        Some(&scope_str),
        Some(&resolved_token_url),
        proxy_url,
    )
    .await
}

async fn accept_oauth_loopback_callback(listener: &TcpListener) -> Result<(String, String)> {
    let (mut socket, _) =
        tokio::time::timeout(std::time::Duration::from_secs(300), listener.accept())
            .await
            .context("timed out waiting for OAuth2 loopback callback on 127.0.0.1")?
            .context("failed accepting OAuth2 loopback callback connection")?;

    let mut req_buf = vec![0u8; 8192];
    let n = socket
        .read(&mut req_buf)
        .await
        .context("failed reading OAuth2 loopback HTTP request")?;
    let req_str = String::from_utf8_lossy(&req_buf[..n]);
    let request_line = req_str.lines().next().unwrap_or("");
    let target = request_line.split_whitespace().nth(1).unwrap_or("");

    let Some((path, query)) = target.split_once('?') else {
        let _ = write_loopback_http_response(
            &mut socket,
            "400 Bad Request",
            "Missing OAuth2 query parameters.",
        )
        .await;
        bail!("OAuth2 loopback callback missing query parameters: `{target}`");
    };
    if !path.starts_with("/callback") {
        let _ =
            write_loopback_http_response(&mut socket, "404 Not Found", "Unexpected callback path.")
                .await;
        bail!("OAuth2 loopback callback hit unexpected path `{path}`");
    }

    let mut code = None;
    let mut state = None;
    let mut oauth_error = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let dk = percent_decode_query(k);
            let dv = percent_decode_query(v);
            match dk.as_str() {
                "code" => code = Some(dv),
                "state" => state = Some(dv),
                "error" => oauth_error = Some(dv),
                _ => {}
            }
        }
    }

    if let Some(err) = oauth_error {
        let _ = write_loopback_http_response(
            &mut socket,
            "400 Bad Request",
            &format!("Authorization denied: {}", html_escape(&err)),
        )
        .await;
        bail!("OAuth2 provider returned error `{err}`");
    }

    let (Some(code), Some(state)) = (code, state) else {
        let _ = write_loopback_http_response(
            &mut socket,
            "400 Bad Request",
            "Missing code or state parameter.",
        )
        .await;
        bail!("OAuth2 loopback callback missing `code` or `state`");
    };

    write_loopback_http_response(
        &mut socket,
        "200 OK",
        "Authorization received by wardbox. You can close this tab now.",
    )
    .await?;

    Ok((code, state))
}

async fn write_loopback_http_response(
    socket: &mut TcpStream,
    status: &str,
    message: &str,
) -> Result<()> {
    let body = format!(
        "<!doctype html><html><body style=\"font-family:system-ui;padding:2rem\"><h2>wardbox</h2><p>{message}</p></body></html>"
    );
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    socket.write_all(resp.as_bytes()).await?;
    socket.flush().await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct SyncOptions {
    pub folder: String,
    pub limit: usize,
    pub calendar_days_back: i64,
    pub calendar_days_ahead: i64,
    pub fnox_config: Option<PathBuf>,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            folder: "INBOX".to_string(),
            limit: 50,
            calendar_days_back: 30,
            calendar_days_ahead: 180,
            fnox_config: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    pub account_id: String,
    pub mail_protocol: Option<String>,
    pub emails_synced: usize,
    pub events_synced: usize,
    pub alerts_caught: usize,
    pub bytes_transferred: u64,
    pub warnings: Vec<String>,
    #[serde(default)]
    pub calendar_sources: Vec<String>,
}

enum ImapStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for ImapStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ImapStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

fn build_rustls_connector() -> Result<TlsConnector> {
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .context("failed configuring rustls protocol versions")?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

async fn connect_imap_stream(host: &str, port: u16, use_tls: bool) -> Result<ImapStream> {
    if !use_tls && !should_bypass_proxy(host) {
        bail!("refusing plaintext IMAP connection to non-loopback host `{host}`");
    }
    let tcp = TcpStream::connect((host, port))
        .await
        .with_context(|| format!("failed connecting to IMAP server {host}:{port}"))?;
    if !use_tls {
        return Ok(ImapStream::Plain(tcp));
    }
    let connector = build_rustls_connector()?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("invalid TLS server name `{host}`"))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .with_context(|| format!("TLS handshake failed with IMAP server {host}:{port}"))?;
    Ok(ImapStream::Tls(Box::new(tls)))
}

fn imap_quote(value: &str) -> Result<String> {
    if value.contains('\r') || value.contains('\n') {
        bail!("IMAP string parameter cannot contain CR or LF");
    }
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!("\"{escaped}\""))
}

fn parse_imap_literal_len(line: &str) -> Option<usize> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let without_brace = trimmed.strip_suffix('}')?;
    let open = without_brace.rfind('{')?;
    let num_str = without_brace[open + 1..].trim_end_matches('+');
    if num_str.is_empty() || !num_str.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    num_str.parse::<usize>().ok()
}

#[derive(Debug, Default)]
struct ImapCommandResponse {
    untagged_lines: Vec<String>,
    literals: Vec<Vec<u8>>,
    tagged_line: String,
    ok: bool,
}

async fn read_imap_line(
    reader: &mut BufReader<tokio::io::ReadHalf<ImapStream>>,
    guard: &mut SyncBudgetGuard,
) -> Result<String> {
    let mut buf = Vec::new();
    let n = reader.read_until(b'\n', &mut buf).await?;
    if n == 0 {
        bail!("unexpected EOF from IMAP server");
    }
    guard
        .record_bytes(n as u64)
        .map_err(|e| anyhow!(e.to_string()))?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

async fn read_imap_response(
    reader: &mut BufReader<tokio::io::ReadHalf<ImapStream>>,
    tag: &str,
    guard: &mut SyncBudgetGuard,
) -> Result<ImapCommandResponse> {
    let mut resp = ImapCommandResponse::default();
    let tag_prefix = format!("{tag} ");

    loop {
        let line = read_imap_line(reader, guard).await?;
        if let Some(rest) = line.strip_prefix(&tag_prefix) {
            let upper = rest.trim_start().to_ascii_uppercase();
            resp.ok = upper.starts_with("OK");
            resp.tagged_line = line.trim_end_matches(['\r', '\n']).to_string();
            return Ok(resp);
        }

        if let Some(lit_len) = parse_imap_literal_len(&line) {
            // Check budget BEFORE allocating literal buffer.
            guard
                .record_bytes(lit_len as u64)
                .map_err(|e| anyhow!(e.to_string()))?;
            let mut literal = vec![0u8; lit_len];
            reader
                .read_exact(&mut literal)
                .await
                .with_context(|| format!("failed reading {lit_len}-byte IMAP literal"))?;
            resp.literals.push(literal);
            let mut combined = line.trim_end_matches(['\r', '\n']).to_string();
            let trailer = read_imap_line(reader, guard).await?;
            combined.push(' ');
            combined.push_str(trailer.trim_end_matches(['\r', '\n']));
            resp.untagged_lines.push(combined);
        } else {
            resp.untagged_lines
                .push(line.trim_end_matches(['\r', '\n']).to_string());
        }
    }
}

async fn send_imap_command(
    reader: &mut BufReader<tokio::io::ReadHalf<ImapStream>>,
    writer: &mut tokio::io::WriteHalf<ImapStream>,
    tag: &str,
    raw_cmd: &str,
    guard: &mut SyncBudgetGuard,
) -> Result<ImapCommandResponse> {
    writer.write_all(raw_cmd.as_bytes()).await?;
    writer.flush().await?;
    read_imap_response(reader, tag, guard).await
}

fn parse_fetch_uid(meta: &str) -> Option<u64> {
    let upper = meta.to_ascii_uppercase();
    let pos = upper.find("UID ")?;
    let rest = &meta[pos + 4..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn parse_fetch_is_read(meta: &str) -> bool {
    let upper = meta.to_ascii_uppercase();
    if let Some(pos) = upper.find("FLAGS (") {
        let rest = &upper[pos + 7..];
        let end = rest.find(')').unwrap_or(rest.len());
        return rest[..end].contains("\\SEEN");
    }
    false
}

/// Syncs emails from an IMAP4rev1 server (pure Rust `tokio-rustls` + `webpki-roots`, zero OpenSSL),
/// honoring Coremail/QQ RFC 2971 `ID`, XOAUTH2 or `LOGIN`, strict `BODY.PEEK[]`, `SyncBudgetGuard`,
/// and full Pre-LLM Firewall sanitization into Turso `Store`.
pub async fn sync_imap_account(
    store: &Store,
    account: &AccountConfig,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    account.validate()?;
    let host = account
        .effective_imap_host()
        .ok_or_else(|| anyhow!("account `{}` has no imap_host configured", account.id))?;
    let port = account.effective_imap_port();
    let use_tls = account.effective_imap_tls();
    let preset = account.preset();
    let wire_opts = preset
        .map(ImapWireOptions::from_preset)
        .unwrap_or(ImapWireOptions {
            send_imap_id: false,
            sasl_ir: true,
            mutf7_folders: false,
        });

    let mut guard = SyncBudgetGuard::new(account.daily_sync_mb, account.circuit_breaker.clone());
    let stream = connect_imap_stream(host, port, use_tls).await?;
    let (read_half, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    let mut tag_seq: u32 = 0;
    let mut next_tag = || {
        tag_seq += 1;
        format!("A{tag_seq:03}")
    };

    // 1. Read server greeting (`* OK ...` or `* PREAUTH ...`)
    let greeting = read_imap_line(&mut reader, &mut guard).await?;
    let greeting_upper = greeting.trim_start().to_ascii_uppercase();
    if !greeting_upper.starts_with("* OK") && !greeting_upper.starts_with("* PREAUTH") {
        bail!("unexpected IMAP server greeting: {}", greeting.trim());
    }

    // 2. Send RFC 2971 ID if required by provider quirks (QQ/163/126/Aliyun/Coremail)
    if wire_opts.send_imap_id {
        let tag = next_tag();
        let cmd = build_imap_id_command(&tag);
        let resp = send_imap_command(&mut reader, &mut writer, &tag, &cmd, &mut guard).await?;
        if !resp.ok {
            return Err(anyhow!(classify_imap_error(
                &account.provider,
                &resp.tagged_line
            )));
        }
    }

    // 3. Authenticate (XOAUTH2 if oauth_refresh_token_ref is configured, else LOGIN)
    if !greeting_upper.starts_with("* PREAUTH") {
        if let Some((client_id, client_secret, refresh_token)) =
            account.resolve_oauth_creds(opts.fnox_config.as_deref())?
        {
            let tokens = exchange_oauth_refresh_token(
                client_id.expose_secret(),
                client_secret.expose_secret(),
                refresh_token.expose_secret(),
                Some(account.effective_oauth_token_url()),
                account.proxy_url.as_deref(),
            )
            .await?;
            let xoauth2 = build_xoauth2_initial_response(&account.email, &tokens.access_token);
            let tag = next_tag();
            if wire_opts.sasl_ir {
                let cmd = format!("{tag} AUTHENTICATE XOAUTH2 {xoauth2}\r\n");
                writer.write_all(cmd.as_bytes()).await?;
                writer.flush().await?;
            } else {
                let cmd = format!("{tag} AUTHENTICATE XOAUTH2\r\n");
                writer.write_all(cmd.as_bytes()).await?;
                writer.flush().await?;
                let cont = read_imap_line(&mut reader, &mut guard).await?;
                if !cont.starts_with('+') {
                    return Err(anyhow!(classify_imap_error(&account.provider, &cont)));
                }
                writer
                    .write_all(format!("{xoauth2}\r\n").as_bytes())
                    .await?;
                writer.flush().await?;
            }

            // Read until tagged response; respond to error continuation `+ ...` with empty line.
            let tag_prefix = format!("{tag} ");
            loop {
                let line = read_imap_line(&mut reader, &mut guard).await?;
                if line.starts_with('+') {
                    writer.write_all(b"\r\n").await?;
                    writer.flush().await?;
                    continue;
                }
                if let Some(rest) = line.strip_prefix(&tag_prefix) {
                    if !rest.trim_start().to_ascii_uppercase().starts_with("OK") {
                        return Err(anyhow!(classify_imap_error(&account.provider, &line)));
                    }
                    break;
                }
            }
        } else {
            let password = account.resolve_secret_with_fnox_config(opts.fnox_config.as_deref())?;
            let tag = next_tag();
            let cmd = format!(
                "{tag} LOGIN {} {}\r\n",
                imap_quote(&account.email)?,
                imap_quote(password.expose_secret())?
            );
            let resp = send_imap_command(&mut reader, &mut writer, &tag, &cmd, &mut guard).await?;
            if !resp.ok {
                return Err(anyhow!(classify_imap_error(
                    &account.provider,
                    &resp.tagged_line
                )));
            }
        }
    }

    // 4. SELECT "<folder>"
    let folder = if opts.folder.trim().is_empty() {
        "INBOX"
    } else {
        opts.folder.trim()
    };
    let select_tag = next_tag();
    let select_cmd = format!("{select_tag} SELECT {}\r\n", imap_quote(folder)?);
    let select_resp = send_imap_command(
        &mut reader,
        &mut writer,
        &select_tag,
        &select_cmd,
        &mut guard,
    )
    .await?;
    if !select_resp.ok {
        return Err(anyhow!(classify_imap_error(
            &account.provider,
            &select_resp.tagged_line
        )));
    }

    // 5. SEARCH ALL -> take latest `limit` sequence numbers
    let search_tag = next_tag();
    let search_cmd = format!("{search_tag} SEARCH ALL\r\n");
    let search_resp = send_imap_command(
        &mut reader,
        &mut writer,
        &search_tag,
        &search_cmd,
        &mut guard,
    )
    .await?;
    if !search_resp.ok {
        return Err(anyhow!(classify_imap_error(
            &account.provider,
            &search_resp.tagged_line
        )));
    }

    let mut seqs: Vec<u64> = Vec::new();
    for line in &search_resp.untagged_lines {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("* SEARCH")
            .or_else(|| trimmed.strip_prefix("* search"))
        {
            for tok in rest.split_whitespace() {
                if let Ok(seq) = tok.parse::<u64>() {
                    seqs.push(seq);
                }
            }
        }
    }
    let limit = opts.limit.max(1);
    let start_idx = seqs.len().saturating_sub(limit);
    let target_seqs = &seqs[start_idx..];

    let canonical_folder = map_special_use_folder(folder, &[]);
    let mut report = SyncReport {
        account_id: account.id.clone(),
        mail_protocol: Some("imap".to_string()),
        ..SyncReport::default()
    };

    // 6. FETCH <seq> (UID FLAGS BODY.PEEK[]) — strictly BODY.PEEK[] so \Seen is untouched
    for &seq in target_seqs {
        let fetch_tag = next_tag();
        let fetch_cmd = format!("{fetch_tag} FETCH {seq} (UID FLAGS BODY.PEEK[])\r\n");
        let fetch_resp =
            send_imap_command(&mut reader, &mut writer, &fetch_tag, &fetch_cmd, &mut guard).await?;
        if !fetch_resp.ok {
            return Err(anyhow!(classify_imap_error(
                &account.provider,
                &fetch_resp.tagged_line
            )));
        }

        let Some(raw_email) = fetch_resp.literals.into_iter().max_by_key(|v| v.len()) else {
            continue;
        };
        let meta = fetch_resp.untagged_lines.join(" ");
        let uid = parse_fetch_uid(&meta).unwrap_or(seq);
        let is_read = parse_fetch_is_read(&meta);

        let parsed = parse_and_sanitize_eml(&raw_email)?;
        let msg_id = if parsed.message_id.trim().is_empty() {
            format!("{}:{}:uid-{uid}", account.id, canonical_folder)
        } else {
            parsed.message_id
        };
        let thread_id = parsed.in_reply_to.clone().unwrap_or_else(|| msg_id.clone());
        report.alerts_caught += parsed.sanitized.alerts.len();

        store
            .insert_message(&MessageRecord {
                id: msg_id,
                thread_id,
                account_id: account.id.clone(),
                folder: canonical_folder.clone(),
                subject: parsed.subject,
                sender: parsed.from,
                recipients: parsed.to,
                date_iso: parsed.date_iso,
                visible_text: parsed.sanitized.visible_text,
                framed_text: parsed.sanitized.framed_text,
                safe_html: parsed.safe_html,
                alerts: parsed.sanitized.alerts,
                tags: vec![format!("imap-uid:{uid}")],
                is_read,
                is_archived: false,
            })
            .await?;
        report.emails_synced += 1;
    }

    // 7. LOGOUT cleanly
    let logout_tag = next_tag();
    let _ = send_imap_command(
        &mut reader,
        &mut writer,
        &logout_tag,
        &format!("{logout_tag} LOGOUT\r\n"),
        &mut guard,
    )
    .await;

    report.bytes_transferred = guard.used_bytes;
    Ok(report)
}

fn format_jmap_addresses(val: Option<&serde_json::Value>) -> Vec<String> {
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|entry| {
            let email = entry.get("email").and_then(|e| e.as_str())?.trim();
            if email.is_empty() {
                return None;
            }
            let name = entry
                .get("name")
                .and_then(|n| n.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            Some(match name {
                Some(n) => format!("{n} <{email}>"),
                None => email.to_string(),
            })
        })
        .collect()
}

fn extract_jmap_body(email: &serde_json::Value, part_list_key: &str) -> Option<String> {
    let body_values = email.get("bodyValues")?.as_object()?;
    let parts = email.get(part_list_key)?.as_array()?;
    let mut chunks = Vec::new();
    for part in parts {
        if let Some(part_id) = part.get("partId").and_then(|v| v.as_str())
            && let Some(val) = body_values
                .get(part_id)
                .and_then(|bv| bv.get("value"))
                .and_then(|v| v.as_str())
        {
            chunks.push(val);
        }
    }
    if chunks.is_empty() {
        None
    } else {
        Some(chunks.join("\n"))
    }
}

/// Resolves JMAP `(api_url, primary_mail_account_id)` from a fetched RFC 8620 Session object.
pub fn extract_jmap_session_endpoints(session: &serde_json::Value) -> Result<(String, String)> {
    let api_url = session
        .get("apiUrl")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("JMAP session missing `apiUrl`"))?
        .to_string();
    let account_id = session
        .get("primaryAccounts")
        .and_then(|p| p.get("urn:ietf:params:jmap:mail"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            session
                .get("accounts")
                .and_then(|a| a.as_object())
                .and_then(|m| m.keys().next())
                .map(String::as_str)
        })
        .ok_or_else(|| anyhow!("JMAP session missing primary mail `accountId`"))?
        .to_string();
    Ok((api_url, account_id))
}

/// Syncs emails from a JMAP server (RFC 8620 / RFC 8621) via `Email/query` + `Email/get`,
/// running the full Pre-LLM Firewall before persisting into Turso `Store`.
pub async fn sync_jmap_account(
    store: &Store,
    account: &AccountConfig,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    account.validate()?;
    let jmap_url = account
        .effective_jmap_url()
        .ok_or_else(|| anyhow!("account `{}` has no jmap_url configured", account.id))?;
    let token = account.resolve_secret_with_fnox_config(opts.fnox_config.as_deref())?;
    let client = build_http_client(account.proxy_url.as_deref())?;
    let mut guard = SyncBudgetGuard::new(account.daily_sync_mb, account.circuit_breaker.clone());

    let session = fetch_jmap_session(&client, jmap_url, &token).await?;
    let (api_url, jmap_account_id) = extract_jmap_session_endpoints(&session)?;

    // 1. Email/query
    let query_body = serde_json::json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [
            [
                "Email/query",
                {
                    "accountId": jmap_account_id,
                    "sort": [{ "property": "receivedAt", "isAscending": false }],
                    "limit": opts.limit.max(1)
                },
                "q0"
            ]
        ]
    });
    let query_resp = client
        .post(&api_url)
        .bearer_auth(token.expose_secret())
        .json(&query_body)
        .send()
        .await
        .with_context(|| format!("JMAP Email/query request to `{api_url}` failed"))?;
    if !query_resp.status().is_success() {
        bail!("JMAP Email/query returned HTTP {}", query_resp.status());
    }
    let query_bytes = query_resp.bytes().await?;
    guard
        .record_bytes(query_bytes.len() as u64)
        .map_err(|e| anyhow!(e.to_string()))?;
    let query_json: serde_json::Value =
        serde_json::from_slice(&query_bytes).context("failed parsing JMAP Email/query JSON")?;

    let ids: Vec<String> = query_json
        .get("methodResponses")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get(0).and_then(|n| n.as_str()) == Some("Email/query"))
        })
        .and_then(|r| r.get(1))
        .and_then(|res| res.get("ids"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|id| id.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let mut report = SyncReport {
        account_id: account.id.clone(),
        mail_protocol: Some("jmap".to_string()),
        ..SyncReport::default()
    };
    if ids.is_empty() {
        report.bytes_transferred = guard.used_bytes;
        return Ok(report);
    }

    // 2. Email/get
    let get_body = serde_json::json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [
            [
                "Email/get",
                {
                    "accountId": jmap_account_id,
                    "ids": ids,
                    "properties": [
                        "id",
                        "threadId",
                        "subject",
                        "from",
                        "to",
                        "receivedAt",
                        "textBody",
                        "htmlBody",
                        "bodyValues",
                        "mailboxIds",
                        "keywords"
                    ],
                    "fetchTextBodyValues": true,
                    "fetchHTMLBodyValues": true
                },
                "g0"
            ]
        ]
    });
    let get_resp = client
        .post(&api_url)
        .bearer_auth(token.expose_secret())
        .json(&get_body)
        .send()
        .await
        .with_context(|| format!("JMAP Email/get request to `{api_url}` failed"))?;
    if !get_resp.status().is_success() {
        bail!("JMAP Email/get returned HTTP {}", get_resp.status());
    }
    let get_bytes = get_resp.bytes().await?;
    guard
        .record_bytes(get_bytes.len() as u64)
        .map_err(|e| anyhow!(e.to_string()))?;
    let get_json: serde_json::Value =
        serde_json::from_slice(&get_bytes).context("failed parsing JMAP Email/get JSON")?;

    let list = get_json
        .get("methodResponses")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get(0).and_then(|n| n.as_str()) == Some("Email/get"))
        })
        .and_then(|r| r.get(1))
        .and_then(|res| res.get("list"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    for email in list {
        let Some(id) = email.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let thread_id = email
            .get("threadId")
            .and_then(|v| v.as_str())
            .unwrap_or(id)
            .to_string();
        let subject = email
            .get("subject")
            .and_then(|v| v.as_str())
            .unwrap_or("(no subject)")
            .to_string();
        let sender = format_jmap_addresses(email.get("from"))
            .into_iter()
            .next()
            .unwrap_or_else(|| "unknown@unknown".to_string());
        let recipients = format_jmap_addresses(email.get("to"));
        let date_iso = email
            .get("receivedAt")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| Utc::now().to_rfc3339());
        let is_read = email
            .get("keywords")
            .and_then(|k| k.get("$seen"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let html_body = extract_jmap_body(&email, "htmlBody");
        let text_body = extract_jmap_body(&email, "textBody");

        let (sanitized, safe_html) = match (html_body, text_body) {
            (Some(html), text_opt) => {
                let (mut s, safe) = sanitize_html(&html, "jmap-html");
                if s.visible_text.trim().is_empty()
                    && let Some(text) = text_opt
                {
                    let ts = sanitize_untrusted_text(&text, "jmap-text");
                    s.visible_text = ts.visible_text;
                    s.framed_text = ts.framed_text;
                    s.alerts.extend(ts.alerts);
                }
                (s, safe)
            }
            (None, Some(text)) => {
                let s = sanitize_untrusted_text(&text, "jmap-text");
                let safe = format!("<pre>{}</pre>", html_escape(&s.visible_text));
                (s, safe)
            }
            (None, None) => {
                let s = sanitize_untrusted_text("", "jmap-empty");
                (s, "<pre></pre>".to_string())
            }
        };

        report.alerts_caught += sanitized.alerts.len();
        store
            .insert_message(&MessageRecord {
                id: id.to_string(),
                thread_id,
                account_id: account.id.clone(),
                folder: opts.folder.clone(),
                subject,
                sender,
                recipients,
                date_iso,
                visible_text: sanitized.visible_text,
                framed_text: sanitized.framed_text,
                safe_html,
                alerts: sanitized.alerts,
                tags: vec!["jmap".to_string()],
                is_read,
                is_archived: false,
            })
            .await?;
        report.emails_synced += 1;
    }

    report.bytes_transferred = guard.used_bytes;
    Ok(report)
}

/// Fetches and parses a read-only `.ics` / `webcal://` calendar subscription URL with
/// SSRF hygiene, per-hop redirect validation, and `SyncBudgetGuard` byte enforcement.
pub async fn fetch_ics_feed(
    client: &reqwest::Client,
    feed_url: &str,
    calendar_id: &str,
    owner_email: Option<&str>,
    guard: &mut SyncBudgetGuard,
) -> Result<Vec<CalendarEvent>> {
    let normalized = normalize_and_validate_calendar_url(feed_url)?;
    let resp = client
        .get(&normalized)
        .header(
            reqwest::header::ACCEPT,
            "text/calendar, text/plain;q=0.9, */*;q=0.1",
        )
        .send()
        .await
        .with_context(|| format!("ICS feed request to `{normalized}` failed"))?;
    if !resp.status().is_success() {
        bail!("ICS feed `{normalized}` returned HTTP {}", resp.status());
    }
    let body =
        read_response_text_with_budget(resp, guard, &format!("ICS feed `{normalized}`")).await?;
    parse_ics(&body, calendar_id, owner_email)
}

/// Syncs a single `.ics` / `webcal://` subscription URL directly into Turso `Store`.
pub async fn sync_ics_feed_url(
    store: &Store,
    feed_url: &str,
    calendar_id: &str,
    owner_email: Option<&str>,
    proxy_url: Option<&str>,
    daily_sync_mb: u64,
    breaker: CircuitBreakerConfig,
) -> Result<SyncReport> {
    let client = build_calendar_http_client(proxy_url)?;
    let mut guard = SyncBudgetGuard::new(daily_sync_mb, breaker);
    let events = fetch_ics_feed(&client, feed_url, calendar_id, owner_email, &mut guard).await?;
    let mut report = SyncReport {
        account_id: calendar_id.to_string(),
        calendar_sources: vec!["ics".to_string()],
        ..SyncReport::default()
    };
    for ev in events {
        report.alerts_caught += ev.alerts.len();
        store.upsert_calendar_event(&ev).await?;
        report.events_synced += 1;
    }
    report.bytes_transferred = guard.used_bytes;
    Ok(report)
}

/// Syncs all configured `ics_urls` on an account into Turso `Store`.
pub async fn sync_ics_feeds_account(
    store: &Store,
    account: &AccountConfig,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    let _ = opts;
    account.validate()?;
    if account.ics_urls.is_empty() {
        bail!("account `{}` has no ics_urls configured", account.id);
    }
    let client = build_calendar_http_client(account.proxy_url.as_deref())?;
    let mut guard = SyncBudgetGuard::new(account.daily_sync_mb, account.circuit_breaker.clone());
    let mut report = SyncReport {
        account_id: account.id.clone(),
        calendar_sources: vec!["ics".to_string()],
        ..SyncReport::default()
    };
    for feed_url in &account.ics_urls {
        let events = fetch_ics_feed(
            &client,
            feed_url,
            &account.id,
            Some(&account.email),
            &mut guard,
        )
        .await?;
        for ev in events {
            report.alerts_caught += ev.alerts.len();
            store.upsert_calendar_event(&ev).await?;
            report.events_synced += 1;
        }
    }
    report.bytes_transferred = guard.used_bytes;
    Ok(report)
}

/// Fetches Microsoft Graph `/me/calendarView` pages with OAuth2 Bearer auth, `@odata.nextLink`
/// pagination (up to 20 pages with same-host/port SSRF guard), and `SyncBudgetGuard` enforcement.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_microsoft_graph_calendar_view(
    client: &reqwest::Client,
    graph_url: &str,
    bearer_token: &SecretString,
    start_utc: DateTime<Utc>,
    end_utc: DateTime<Utc>,
    calendar_id: &str,
    owner_email: Option<&str>,
    guard: &mut SyncBudgetGuard,
) -> Result<Vec<CalendarEvent>> {
    const MAX_GRAPH_PAGES: usize = 20;

    let normalized = normalize_and_validate_calendar_url(graph_url)?;
    let mut initial_url = reqwest::Url::parse(&normalized)
        .with_context(|| format!("invalid Microsoft Graph URL `{normalized}`"))?;
    let base_scheme = initial_url.scheme().to_ascii_lowercase();
    let base_host = initial_url.host_str().map(str::to_ascii_lowercase);
    let base_port = initial_url.port_or_known_default();
    {
        let mut pairs = initial_url.query_pairs_mut();
        pairs.append_pair("startDateTime", &start_utc.to_rfc3339());
        pairs.append_pair("endDateTime", &end_utc.to_rfc3339());
        pairs.append_pair("$top", "100");
    }

    let mut current_url = initial_url.to_string();
    let mut all_events = Vec::new();

    for _page in 0..MAX_GRAPH_PAGES {
        let resp = client
            .get(&current_url)
            .bearer_auth(bearer_token.expose_secret())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .with_context(|| {
                format!("Microsoft Graph calendarView request to `{current_url}` failed")
            })?;
        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = read_error_snippet(resp, 4096).await;
            bail!("Microsoft Graph calendarView returned HTTP {status}: {err_body}");
        }
        let body =
            read_response_text_with_budget(resp, guard, "Microsoft Graph calendarView").await?;

        let page_events = parse_microsoft_graph_events(&body, calendar_id, owner_email)?;
        all_events.extend(page_events);

        let Some(next_link) = extract_microsoft_graph_next_link(&body) else {
            break;
        };
        let validated_next = normalize_and_validate_calendar_url(&next_link)
            .context("invalid Microsoft Graph @odata.nextLink URL")?;
        let next_parsed = reqwest::Url::parse(&validated_next)?;
        let next_scheme = next_parsed.scheme().to_ascii_lowercase();
        let next_host = next_parsed.host_str().map(str::to_ascii_lowercase);
        let next_port = next_parsed.port_or_known_default();
        if next_scheme != base_scheme || next_host != base_host || next_port != base_port {
            bail!(
                "refusing cross-origin or scheme-changed Microsoft Graph @odata.nextLink `{next_scheme}://{}` (expected `{base_scheme}://{}`)",
                next_host.as_deref().unwrap_or(""),
                base_host.as_deref().unwrap_or("")
            );
        }
        current_url = validated_next;
    }

    Ok(all_events)
}

/// Syncs Microsoft 365 / Outlook calendar events via Microsoft Graph `/me/calendarView`.
pub async fn sync_microsoft_graph_calendar(
    store: &Store,
    account: &AccountConfig,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    account.validate()?;
    let graph_url = account.effective_microsoft_graph_url().ok_or_else(|| {
        anyhow!(
            "account `{}` has no microsoft_graph_url configured",
            account.id
        )
    })?;
    let bearer = resolve_account_oauth_bearer(
        account,
        opts.fnox_config.as_deref(),
        Some("Calendars.ReadWrite offline_access"),
    )
    .await?
    .ok_or_else(|| {
        anyhow!(
            "account `{}` requires oauth_refresh_token_ref or oauth_access_token_ref for Microsoft Graph calendar sync",
            account.id
        )
    })?;

    let client = build_same_origin_calendar_http_client(account.proxy_url.as_deref())?;
    let mut guard = SyncBudgetGuard::new(account.daily_sync_mb, account.circuit_breaker.clone());
    let now = Utc::now();
    let start_utc = now - Duration::days(opts.calendar_days_back.max(1));
    let end_utc = now + Duration::days(opts.calendar_days_ahead.max(1));

    let events = fetch_microsoft_graph_calendar_view(
        &client,
        graph_url,
        &bearer,
        start_utc,
        end_utc,
        &account.id,
        Some(&account.email),
        &mut guard,
    )
    .await?;

    let mut report = SyncReport {
        account_id: account.id.clone(),
        calendar_sources: vec!["microsoft-graph".to_string()],
        ..SyncReport::default()
    };
    for ev in events {
        report.alerts_caught += ev.alerts.len();
        store.upsert_calendar_event(&ev).await?;
        report.events_synced += 1;
    }
    report.bytes_transferred = guard.used_bytes;
    Ok(report)
}

/// Pure JXA script passed via `osascript -l JavaScript -e <script> <start_rfc3339> <end_rfc3339>`.
/// Date bounds arrive strictly in `argv` (never interpolated into JavaScript source).
pub const APPLE_CALENDAR_JXA_SCRIPT: &str = r#"function run(argv) {
  var startMs = Date.parse(argv[0]);
  var endMs = Date.parse(argv[1]);
  var startDate = new Date(startMs);
  var endDate = new Date(endMs);
  var app = Application("Calendar");
  var out = [];
  var cals = app.calendars();
  for (var i = 0; i < cals.length; i++) {
    var cal = cals[i];
    var calName = "";
    try { calName = String(cal.name() || ""); } catch (e) {}
    var evs = [];
    try {
      evs = cal.events.whose({
        _and: [
          { startDate: { _greaterThanEquals: startDate } },
          { startDate: { _lessThanEquals: endDate } }
        ]
      })();
    } catch (e) {
      try { evs = cal.events(); } catch (e2) { evs = []; }
    }
    for (var j = 0; j < evs.length; j++) {
      var ev = evs[j];
      try {
        var s = ev.startDate();
        if (!s) continue;
        var e = null;
        try { e = ev.endDate(); } catch (_) {}
        var sMs = s.getTime();
        var eMs = e ? e.getTime() : sMs + 3600000;
        if (eMs < startMs || sMs > endMs) continue;
        var uid = "";
        try { uid = String(ev.uid() || ""); } catch (_) {}
        var summary = "";
        try { summary = String(ev.summary() || ""); } catch (_) {}
        var desc = "";
        try { desc = String(ev.description() || ""); } catch (_) {}
        var loc = "";
        try { loc = String(ev.location() || ""); } catch (_) {}
        var url = "";
        try { url = String(ev.url() || ""); } catch (_) {}
        var status = "";
        try { status = String(ev.status() || ""); } catch (_) {}
        var rec = "";
        try { rec = String(ev.recurrence() || ""); } catch (_) {}
        var org = "";
        try {
          if (typeof ev.organizer === "function") {
            var rawOrg = ev.organizer();
            if (rawOrg) {
              if (typeof rawOrg.email === "function") { org = String(rawOrg.email() || ""); }
              else { org = String(rawOrg || ""); }
            }
          }
        } catch (_) {}
        var atts = [];
        try {
          var rawAtts = ev.attendees();
          for (var k = 0; k < rawAtts.length; k++) {
            var a = rawAtts[k];
            var aName = "";
            var aEmail = "";
            var aStatus = "";
            try { aName = String(a.displayName() || ""); } catch (_) {}
            try { aEmail = String(a.email() || ""); } catch (_) {}
            try { aStatus = String(a.participationStatus() || ""); } catch (_) {}
            atts.push({ name: aName, email: aEmail, status: aStatus });
          }
        } catch (_) {}
        out.push({
          uid: uid,
          calendar: calName,
          summary: summary,
          description: desc,
          location: loc,
          url: url,
          start: s.toISOString(),
          end: e ? e.toISOString() : null,
          status: status,
          recurrence: rec || null,
          organizer: org || null,
          attendees: atts
        });
      } catch (_) {}
    }
  }
  return JSON.stringify(out);
}"#;

/// Maximum wall-clock execution time for the macOS `osascript` Apple Calendar JXA bridge.
pub const APPLE_CALENDAR_JXA_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Runs a subprocess with a strict wall-clock timeout while draining stdout/stderr on background
/// reader threads to avoid OS pipe buffer deadlocks, killing and reaping the child on timeout.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn run_command_with_timeout(
    cmd: &mut std::process::Command,
    timeout: std::time::Duration,
) -> Result<std::process::Output> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration as StdDuration, Instant};

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed spawning subprocess")?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            pipe.read_to_end(&mut buf)?;
        }
        Ok(buf)
    });
    let stderr_thread = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            pipe.read_to_end(&mut buf)?;
        }
        Ok(buf)
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .context("failed polling subprocess status")?
        {
            break Some(status);
        }
        let now = Instant::now();
        if now >= deadline {
            break None;
        }
        let remaining = deadline.saturating_duration_since(now);
        std::thread::sleep(remaining.min(StdDuration::from_millis(25)));
    };

    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        let _ = stdout_thread.join();
        let _ = stderr_thread.join();
        bail!(
            "subprocess timed out after {}s (macOS Automation prompt or Calendar.app may be blocking)",
            timeout.as_secs()
        );
    };

    let stdout = stdout_thread
        .join()
        .map_err(|_| anyhow!("subprocess stdout reader thread panicked"))?
        .context("failed reading subprocess stdout")?;
    let stderr = stderr_thread
        .join()
        .map_err(|_| anyhow!("subprocess stderr reader thread panicked"))?
        .context("failed reading subprocess stderr")?;

    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// Runs the macOS Calendar.app JXA bridge via `osascript` (zero `unsafe` code, bounded timeout).
/// On non-macOS targets, returns a clear error explaining alternatives.
pub fn run_apple_calendar_jxa(start_utc: DateTime<Utc>, end_utc: DateTime<Utc>) -> Result<String> {
    #[cfg(target_os = "macos")]
    {
        let start_arg = start_utc.to_rfc3339();
        let end_arg = end_utc.to_rfc3339();
        let mut cmd = std::process::Command::new("osascript");
        cmd.args([
            "-l",
            "JavaScript",
            "-e",
            APPLE_CALENDAR_JXA_SCRIPT,
            &start_arg,
            &end_arg,
        ]);
        let output = run_command_with_timeout(&mut cmd, APPLE_CALENDAR_JXA_TIMEOUT)
            .context("failed executing macOS `osascript` for Apple Calendar sync")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            if stderr.contains("-1743") || stderr.to_ascii_lowercase().contains("not authorized") {
                bail!(
                    "macOS denied Automation access to Calendar.app ({stderr}). Grant permission in System Settings -> Privacy & Security -> Automation -> allow your terminal to control Calendar."
                );
            }
            bail!("Apple Calendar JXA reader failed: {stderr}");
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (start_utc, end_utc);
        bail!(
            "Apple Calendar local sync via JXA is only supported on macOS; on Linux/Windows configure iCloud CalDAV (`caldav_url = \"https://caldav.icloud.com/\"`) or read-only `ics_urls`"
        )
    }
}

/// Cross-platform Apple Calendar sync entry point with injectable runner (for deterministic tests).
pub async fn sync_apple_calendar_with_runner<F>(
    store: &Store,
    calendar_id: &str,
    owner_email: Option<&str>,
    daily_sync_mb: u64,
    breaker: CircuitBreakerConfig,
    opts: &SyncOptions,
    runner: F,
) -> Result<SyncReport>
where
    F: FnOnce(DateTime<Utc>, DateTime<Utc>) -> Result<String> + Send + 'static,
{
    let now = Utc::now();
    let start_utc = now - Duration::days(opts.calendar_days_back.max(1));
    let end_utc = now + Duration::days(opts.calendar_days_ahead.max(1));

    let raw_json = tokio::task::spawn_blocking(move || runner(start_utc, end_utc))
        .await
        .context("Apple Calendar reader task panicked")??;

    let mut guard = SyncBudgetGuard::new(daily_sync_mb, breaker);
    guard
        .record_bytes(raw_json.len() as u64)
        .map_err(|e| anyhow!(e.to_string()))?;

    let events = parse_apple_calendar_json(&raw_json, calendar_id, owner_email)?;
    let mut report = SyncReport {
        account_id: calendar_id.to_string(),
        calendar_sources: vec!["apple-calendar".to_string()],
        ..SyncReport::default()
    };
    for ev in events {
        report.alerts_caught += ev.alerts.len();
        store.upsert_calendar_event(&ev).await?;
        report.events_synced += 1;
    }
    report.bytes_transferred = guard.used_bytes;
    Ok(report)
}

/// Standalone macOS Apple Calendar sync helper (zero `config.toml` required).
pub async fn sync_apple_calendar(
    store: &Store,
    calendar_id: &str,
    owner_email: Option<&str>,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    sync_apple_calendar_with_runner(
        store,
        calendar_id,
        owner_email,
        512,
        CircuitBreakerConfig::default(),
        opts,
        run_apple_calendar_jxa,
    )
    .await
}

/// Syncs macOS Apple Calendar events associated with a configured `AccountConfig`.
pub async fn sync_apple_calendar_account(
    store: &Store,
    account: &AccountConfig,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    account.validate()?;
    sync_apple_calendar_with_runner(
        store,
        &account.id,
        Some(&account.email),
        account.daily_sync_mb,
        account.circuit_breaker.clone(),
        opts,
        run_apple_calendar_jxa,
    )
    .await
}

/// Syncs RFC 5545 calendar events from a CalDAV server via `PROPFIND` + `REPORT`,
/// authenticating with OAuth2 Bearer when configured (Google CalDAV / BYO OAuth) or falling
/// back to Basic app-password auth, sanitizing all untrusted `.ics` fields into Turso `Store`.
pub async fn sync_caldav_account(
    store: &Store,
    account: &AccountConfig,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    account.validate()?;
    let raw_caldav_url = account
        .resolved_caldav_url()
        .ok_or_else(|| anyhow!("account `{}` has no caldav_url configured", account.id))?;
    let caldav_url = normalize_and_validate_calendar_url(&raw_caldav_url)
        .with_context(|| format!("invalid caldav_url on account `{}`", account.id))?;
    let oauth_bearer =
        resolve_account_oauth_bearer(account, opts.fnox_config.as_deref(), None).await?;
    let basic_password = if oauth_bearer.is_none() {
        Some(account.resolve_caldav_secret_with_fnox_config(opts.fnox_config.as_deref())?)
    } else {
        None
    };
    let auth = match (&oauth_bearer, &basic_password) {
        (Some(token), _) => CalDavAuth::Bearer(token),
        (None, Some(password)) => CalDavAuth::Basic {
            username: &account.email,
            password,
        },
        (None, None) => unreachable!("either oauth_bearer or basic_password is resolved"),
    };

    let client = build_same_origin_calendar_http_client(account.proxy_url.as_deref())?;
    let mut guard = SyncBudgetGuard::new(account.daily_sync_mb, account.circuit_breaker.clone());

    let _propfind_xml = caldav_propfind_with_auth(&client, &caldav_url, auth, &mut guard).await?;

    let now = Utc::now();
    let start_utc = now - Duration::days(opts.calendar_days_back.max(1));
    let end_utc = now + Duration::days(opts.calendar_days_ahead.max(1));
    let events = caldav_report_vevents_with_auth(
        &client,
        &caldav_url,
        &account.id,
        Some(&account.email),
        auth,
        start_utc,
        end_utc,
        &mut guard,
    )
    .await?;

    let mut report = SyncReport {
        account_id: account.id.clone(),
        calendar_sources: vec!["caldav".to_string()],
        ..SyncReport::default()
    };
    if let Some(preset) = account.preset()
        && let Some(warn) = preset.quirks.caldav_warning
    {
        report.warnings.push(warn.to_string());
    }

    for ev in events {
        report.alerts_caught += ev.alerts.len();
        store.upsert_calendar_event(&ev).await?;
        report.events_synced += 1;
    }

    report.bytes_transferred = guard.used_bytes;
    Ok(report)
}

fn merge_calendar_report(combined: &mut SyncReport, cal_rep: SyncReport) {
    combined.events_synced += cal_rep.events_synced;
    combined.alerts_caught += cal_rep.alerts_caught;
    combined.bytes_transferred += cal_rep.bytes_transferred;
    combined.warnings.extend(cal_rep.warnings);
    for src in cal_rep.calendar_sources {
        if !combined.calendar_sources.contains(&src) {
            combined.calendar_sources.push(src);
        }
    }
}

/// Unified sync orchestrator: syncs mail (JMAP preferred over IMAP) plus all configured
/// calendar sources (CalDAV, `.ics` URL feeds, Microsoft Graph, and macOS Apple Calendar).
pub async fn sync_account(
    store: &Store,
    account: &AccountConfig,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    account.validate()?;
    let mut combined = SyncReport {
        account_id: account.id.clone(),
        ..SyncReport::default()
    };

    let has_any_calendar = account.caldav_url.is_some()
        || !account.ics_urls.is_empty()
        || account.effective_microsoft_graph_url().is_some()
        || account.apple_calendar;
    let is_microsoft_graph_only = account.effective_microsoft_graph_url().is_some()
        && account.imap_host.is_none()
        && account.secret_ref.is_none();
    let has_explicit_or_mail_creds = account.imap_host.is_some()
        || account.secret_ref.is_some()
        || (account.oauth_refresh_token_ref.is_some()
            && account.oauth_client_secret_ref.is_some()
            && !is_microsoft_graph_only);
    let should_sync_jmap = account.jmap_url.is_some()
        || (account.effective_jmap_url().is_some() && account.secret_ref.is_some());
    let should_sync_imap = account.imap_host.is_some()
        || (account.effective_imap_host().is_some()
            && (has_explicit_or_mail_creds || !has_any_calendar));
    let has_caldav_creds = account.caldav_secret_ref.is_some()
        || account.secret_ref.is_some()
        || account.oauth_refresh_token_ref.is_some()
        || account.oauth_access_token_ref.is_some();
    let should_sync_caldav = account.caldav_url.is_some()
        || (account.resolved_caldav_url().is_some()
            && has_caldav_creds
            && !is_microsoft_graph_only);

    let mut did_any = false;
    if should_sync_jmap {
        did_any = true;
        let mail_rep = sync_jmap_account(store, account, opts).await?;
        combined.mail_protocol = mail_rep.mail_protocol;
        combined.emails_synced += mail_rep.emails_synced;
        combined.alerts_caught += mail_rep.alerts_caught;
        combined.bytes_transferred += mail_rep.bytes_transferred;
        combined.warnings.extend(mail_rep.warnings);
    } else if should_sync_imap {
        did_any = true;
        let mail_rep = sync_imap_account(store, account, opts).await?;
        combined.mail_protocol = mail_rep.mail_protocol;
        combined.emails_synced += mail_rep.emails_synced;
        combined.alerts_caught += mail_rep.alerts_caught;
        combined.bytes_transferred += mail_rep.bytes_transferred;
        combined.warnings.extend(mail_rep.warnings);
    }

    if should_sync_caldav {
        did_any = true;
        let cal_rep = sync_caldav_account(store, account, opts).await?;
        merge_calendar_report(&mut combined, cal_rep);
    }

    if !account.ics_urls.is_empty() {
        did_any = true;
        let ics_rep = sync_ics_feeds_account(store, account, opts).await?;
        merge_calendar_report(&mut combined, ics_rep);
    }

    if account.effective_microsoft_graph_url().is_some() {
        did_any = true;
        let graph_rep = sync_microsoft_graph_calendar(store, account, opts).await?;
        merge_calendar_report(&mut combined, graph_rep);
    }

    if account.apple_calendar {
        did_any = true;
        let apple_rep = sync_apple_calendar_account(store, account, opts).await?;
        merge_calendar_report(&mut combined, apple_rep);
    }

    if !did_any {
        bail!(
            "account `{}` has no jmap_url, imap_host, caldav_url, ics_urls, microsoft_graph_url, or apple_calendar configured",
            account.id
        );
    }

    Ok(combined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::provider_by_id;

    #[test]
    fn decodes_mutf7_chinese_imap_folders() {
        assert_eq!(decode_mutf7("&XfJT0ZAB-").unwrap(), "已发送");
        assert_eq!(decode_mutf7("&g0l6P3ux-").unwrap(), "草稿箱");
        assert_eq!(decode_mutf7("&XfJSIJZk-").unwrap(), "已删除");
        assert_eq!(decode_mutf7("&V4NXPpCuTvY-").unwrap(), "垃圾邮件");
        assert_eq!(decode_mutf7("R&-D&-Ops").unwrap(), "R&D&Ops");
        assert_eq!(map_special_use_folder("&XfJT0ZAB-", &[]), "Sent");
        assert_eq!(map_special_use_folder("Custom", &["\\Trash"]), "Trash");
    }

    #[test]
    fn coremail_qq_imap_quirks_and_error_classification() {
        let id_cmd = build_imap_id_command("A001");
        assert!(id_cmd.starts_with("A001 ID (\"name\" \"wardbox\""));
        assert!(id_cmd.ends_with("\r\n"));

        let empty_status = parse_tolerant_imap_status("* STATUS \"INBOX\" ()").unwrap();
        assert_eq!(empty_status.mailbox, "INBOX");
        assert_eq!(empty_status.messages, None);

        let full_status =
            parse_tolerant_imap_status("* STATUS \"&XfJT0ZAB-\" (MESSAGES 17 UNSEEN 2)").unwrap();
        assert_eq!(full_status.mailbox, "已发送");
        assert_eq!(full_status.messages, Some(17));
        assert_eq!(full_status.unseen, Some(2));

        let err = classify_imap_error("qq", "A04 NO Fetch volume limit exceed");
        assert!(matches!(err, SyncError::Throttled { .. }));
        assert!(!matches!(err, SyncError::AuthFailed { .. }));

        let auth_err = classify_imap_error("163", "A01 NO Unsafe Login");
        assert!(matches!(auth_err, SyncError::AuthFailed { .. }));

        let feishu = provider_by_id("feishu").unwrap();
        assert!(matches!(
            ensure_caldav_writable(feishu),
            Err(SyncError::ReadOnlyCalendar { .. })
        ));
    }

    #[test]
    fn builds_proxied_http_client_cleanly() {
        assert!(build_http_client(None).is_ok());
        assert!(build_http_client(Some("socks5h://127.0.0.1:7890")).is_ok());
        assert!(build_http_client(Some("http://127.0.0.1:8080")).is_ok());
        assert!(build_http_client(Some("badscheme://host")).is_err());
        assert!(build_calendar_http_client(None).is_ok());
        assert!(build_calendar_http_client(Some("socks5h://127.0.0.1:7890")).is_ok());
    }

    #[test]
    fn microsoft_oauth_authorize_url_includes_pkce_and_tenant() {
        let (_verifier, challenge) = generate_pkce_verifier_and_challenge();
        let url = build_microsoft_oauth_authorize_url(
            "ms-client-id-123",
            "http://127.0.0.1:43210/callback",
            "state-xyz",
            &challenge,
            "common",
            DEFAULT_MICROSOFT_OAUTH_SCOPES,
        )
        .unwrap();
        assert!(url.starts_with("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?"));
        assert!(url.contains("client_id=ms-client-id-123"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("Calendars.ReadWrite"));
        assert!(url.contains("offline_access"));
        assert!(url.contains("state=state-xyz"));

        let custom = build_microsoft_oauth_authorize_url(
            "ms-client-id-123",
            "http://127.0.0.1:43210/callback",
            "state-xyz",
            &challenge,
            "consumers",
            &["Calendars.Read", "offline_access"],
        )
        .unwrap();
        assert!(
            custom
                .starts_with("https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize?")
        );
        assert!(
            build_microsoft_oauth_authorize_url(
                "ms-client-id-123",
                "http://127.0.0.1:43210/callback",
                "state-xyz",
                &challenge,
                "../evil",
                DEFAULT_MICROSOFT_OAUTH_SCOPES,
            )
            .is_err()
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn non_macos_apple_calendar_runner_returns_clear_error() {
        let now = Utc::now();
        let err = run_apple_calendar_jxa(now - Duration::days(1), now + Duration::days(1))
            .expect_err("Apple Calendar JXA must return a clear error on non-macOS");
        let msg = err.to_string();
        assert!(msg.contains("macOS"));
        assert!(msg.contains("CalDAV") || msg.contains("ics_urls"));
    }

    #[test]
    fn calendar_redirect_policy_blocks_downgrades_loopback_pivots_and_cross_origin() {
        let remote = reqwest::Url::parse("https://calendar.example.com/feed.ics").unwrap();
        let other_https = reqwest::Url::parse("https://cdn.example.com/feed.ics").unwrap();
        let same_origin = reqwest::Url::parse("https://calendar.example.com/v2/feed.ics").unwrap();
        let local_http = reqwest::Url::parse("http://127.0.0.1:8080/secret").unwrap();
        let local_https = reqwest::Url::parse("https://127.0.0.1:8443/secret").unwrap();
        let localhost_https = reqwest::Url::parse("https://localhost/secret").unwrap();
        let ipv6_loopback = reqwest::Url::parse("https://[::1]/secret").unwrap();
        let sub_localhost = reqwest::Url::parse("https://bridge.localhost/secret").unwrap();

        // Remote -> loopback (both http and https) MUST be rejected
        for target in [
            &local_http,
            &local_https,
            &localhost_https,
            &ipv6_loopback,
            &sub_localhost,
        ] {
            assert!(
                validate_calendar_redirect_hop(std::slice::from_ref(&remote), target, false)
                    .is_err(),
                "expected remote -> `{target}` redirect to be blocked"
            );
        }

        // HTTPS -> HTTP downgrade even on loopback MUST be rejected
        assert!(
            validate_calendar_redirect_hop(std::slice::from_ref(&local_https), &local_http, false)
                .is_err()
        );

        // ICS feed (same_origin_only=false) permits remote HTTPS -> remote HTTPS
        assert!(
            validate_calendar_redirect_hop(std::slice::from_ref(&remote), &other_https, false)
                .is_ok()
        );

        // Graph/CalDAV (same_origin_only=true) blocks cross-origin HTTPS and allows same-origin
        assert!(
            validate_calendar_redirect_hop(std::slice::from_ref(&remote), &other_https, true)
                .is_err()
        );
        assert!(
            validate_calendar_redirect_hop(std::slice::from_ref(&remote), &same_origin, true)
                .is_ok()
        );
    }

    #[test]
    fn caldav_xml_decodes_google_cr_lf_and_quote_entities_without_double_decoding() {
        let xml = concat!(
            r#"<?xml version="1.0" encoding="utf-8"?>"#,
            r#"<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">"#,
            r#"<D:response><D:propstat><D:prop><C:calendar-data>"#,
            "BEGIN:VCALENDAR&#13;\n",
            "VERSION:2.0&#xD;\n",
            "BEGIN:VEVENT&#x0D;\n",
            "UID:google-caldav-1@example.com&#13;\n",
            "DTSTART:20261215T100000Z&#13;\n",
            "DTEND:20261215T110000Z&#13;\n",
            "SUMMARY:Q&amp;A &quot;Budget&quot; &apos;Review&apos; &lt;2026&gt;&#13;\n",
            "DESCRIPTION:Literal entity &amp;#13; stays escaped&#13;\n",
            "END:VEVENT&#13;\n",
            "END:VCALENDAR",
            r#"</C:calendar-data></D:prop></D:propstat></D:response></D:multistatus>"#
        );

        let events =
            extract_events_from_caldav_xml(xml, "google-cal", Some("alice@gmail.com")).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].uid, "google-caldav-1@example.com");
        assert_eq!(events[0].summary, "Q&A \"Budget\" 'Review' <2026>");
        assert_eq!(events[0].description, "Literal entity &#13; stays escaped");
    }

    #[tokio::test]
    async fn chunked_ics_and_graph_responses_enforce_sync_budget_incrementally() {
        // Chunked HTTP/1.1 server sending ~1.5 MB with NO Content-Length header
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf).await;
                let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/calendar\r\nTransfer-Encoding: chunked\r\n\r\n";
                if stream.write_all(headers.as_bytes()).await.is_err() {
                    continue;
                }
                let chunk_data = vec![b'A'; 128 * 1024];
                let chunk_hdr = format!("{:x}\r\n", chunk_data.len());
                for _ in 0..16 {
                    if stream.write_all(chunk_hdr.as_bytes()).await.is_err()
                        || stream.write_all(&chunk_data).await.is_err()
                        || stream.write_all(b"\r\n").await.is_err()
                    {
                        break;
                    }
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
            }
        });

        let client = build_calendar_http_client(None).unwrap();
        let mut guard = SyncBudgetGuard::new(1, CircuitBreakerConfig::default());
        let err = fetch_ics_feed(
            &client,
            &format!("http://{addr}/huge.ics"),
            "chunked-ics",
            None,
            &mut guard,
        )
        .await
        .expect_err("chunked ICS exceeding 1 MB budget must fail");
        assert!(err.to_string().contains("budget exceeded"), "{err}");

        let mut graph_guard = SyncBudgetGuard::new(1, CircuitBreakerConfig::default());
        let now = Utc::now();
        let graph_err = fetch_microsoft_graph_calendar_view(
            &client,
            &format!("http://{addr}/v1.0/me/calendarView"),
            &SecretString::from("tok".to_string()),
            now - Duration::days(1),
            now + Duration::days(1),
            "chunked-graph",
            None,
            &mut graph_guard,
        )
        .await
        .expect_err("chunked Graph response exceeding 1 MB budget must fail");
        assert!(
            graph_err.to_string().contains("budget exceeded"),
            "{graph_err}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn graph_next_link_rejects_scheme_change_and_caldav_enforces_report_budget_and_same_origin()
     {
        // 1. Graph @odata.nextLink scheme change (http -> https on same loopback host/port)
        let graph_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let graph_addr = graph_listener.local_addr().unwrap();
        let graph_srv = tokio::spawn(async move {
            let (mut stream, _) = graph_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf).await;
            let body = format!(
                r#"{{"value":[],"@odata.nextLink":"https://{graph_addr}/v1.0/me/calendarView?$skiptoken=2"}}"#
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });

        let client = build_same_origin_calendar_http_client(None).unwrap();
        let mut guard = SyncBudgetGuard::new(10, CircuitBreakerConfig::default());
        let now = Utc::now();
        let err = fetch_microsoft_graph_calendar_view(
            &client,
            &format!("http://{graph_addr}/v1.0/me/calendarView"),
            &SecretString::from("tok".to_string()),
            now - Duration::days(1),
            now + Duration::days(1),
            "graph-scheme",
            None,
            &mut guard,
        )
        .await
        .expect_err("scheme change in @odata.nextLink must be rejected");
        assert!(
            err.to_string().contains("scheme-changed") || err.to_string().contains("cross-origin"),
            "{err}"
        );
        graph_srv.abort();

        // 2. CalDAV REPORT charges SyncBudgetGuard and rejects oversized chunked REPORT
        let caldav_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let caldav_addr = caldav_listener.local_addr().unwrap();
        let caldav_srv = tokio::spawn(async move {
            let (mut stream, _) = caldav_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf).await;
            let headers = "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = stream.write_all(headers.as_bytes()).await;
            let chunk_data = vec![b'X'; 128 * 1024];
            let chunk_hdr = format!("{:x}\r\n", chunk_data.len());
            for _ in 0..16 {
                if stream.write_all(chunk_hdr.as_bytes()).await.is_err()
                    || stream.write_all(&chunk_data).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        });

        let mut caldav_guard = SyncBudgetGuard::new(1, CircuitBreakerConfig::default());
        let report_err = caldav_report_vevents_with_auth(
            &client,
            &format!("http://{caldav_addr}/cal/"),
            "caldav-budget",
            Some("alice@example.com"),
            CalDavAuth::Bearer(&SecretString::from("tok".to_string())),
            now - Duration::days(1),
            now + Duration::days(1),
            &mut caldav_guard,
        )
        .await
        .expect_err("oversized CalDAV REPORT must exceed SyncBudgetGuard");
        assert!(
            report_err.to_string().contains("budget exceeded"),
            "{report_err}"
        );
        assert!(caldav_guard.used_bytes > 1024 * 1024);
        caldav_srv.abort();

        // 3. Same-origin CalDAV client blocks cross-origin redirect to another port
        let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        let other_port = redir_addr.port().wrapping_add(1).max(1024);
        let redir_srv = tokio::spawn(async move {
            let (mut stream, _) = redir_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{other_port}/stolen\r\nContent-Length: 0\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });

        let mut redir_guard = SyncBudgetGuard::new(10, CircuitBreakerConfig::default());
        let redir_err = caldav_propfind_with_auth(
            &client,
            &format!("http://{redir_addr}/cal/"),
            CalDavAuth::Bearer(&SecretString::from("tok".to_string())),
            &mut redir_guard,
        )
        .await
        .expect_err("cross-origin CalDAV redirect must be blocked");
        assert!(
            format!("{redir_err:#}").contains("cross-origin")
                || format!("{redir_err:#}").contains("blocked"),
            "{redir_err:#}"
        );
        redir_srv.abort();
    }

    #[cfg(unix)]
    #[test]
    fn command_timeout_kills_hung_subprocess_and_passes_fast_subprocess() {
        let mut fast = std::process::Command::new("sh");
        fast.args(["-c", "printf ok"]);
        let out = run_command_with_timeout(&mut fast, std::time::Duration::from_secs(5)).unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"ok");

        let mut slow = std::process::Command::new("sh");
        slow.args(["-c", "sleep 5"]);
        let start = std::time::Instant::now();
        let err = run_command_with_timeout(&mut slow, std::time::Duration::from_millis(150))
            .expect_err("hung subprocess must time out");
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "timeout took too long: {:?}",
            start.elapsed()
        );
    }
}
