#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use chrono::{DateTime, Utc};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::calendar::{CalendarEvent, parse_ics};
use crate::config::{CircuitBreakerConfig, ProviderPreset, validate_proxy_url};
use crate::sanitize::decode_raw_email;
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
/// right after login to avoid `NO Unsafe Login` rejections.
pub fn build_imap_id_command(tag: &str) -> String {
    format!(
        "{tag} ID (\"name\" \"wardbox\" \"version\" \"{}\")\r\n",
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

/// Builds a `reqwest::Client` configured with optional per-account `socks5h://`/`socks5://`/`http://`
/// proxy while ALWAYS bypassing loopback (`127.0.0.1`, `localhost`, `::1`) for OAuth callbacks.
pub fn build_http_client(proxy_url: Option<&str>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent(format!("wardbox/{}", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(30));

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

/// Executes a CalDAV `PROPFIND` (Depth: 1) over the per-account proxied HTTP client.
pub async fn caldav_propfind(
    client: &reqwest::Client,
    caldav_url: &str,
    username: &str,
    password: &SecretString,
) -> Result<String> {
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

    let resp = client
        .request(method, caldav_url)
        .basic_auth(username, Some(password.expose_secret()))
        .headers(headers)
        .body(body)
        .send()
        .await
        .with_context(|| format!("CalDAV PROPFIND to `{caldav_url}` failed"))?;
    if !resp.status().is_success() && resp.status().as_u16() != 207 {
        bail!("CalDAV PROPFIND returned HTTP {}", resp.status());
    }
    resp.text()
        .await
        .context("failed reading CalDAV PROPFIND body")
}

/// Executes a CalDAV `REPORT` (`calendar-query`) and parses embedded `.ics` `calendar-data` blocks.
pub async fn caldav_report_vevents(
    client: &reqwest::Client,
    caldav_url: &str,
    calendar_id: &str,
    username: &str,
    password: &SecretString,
    start_utc: DateTime<Utc>,
    end_utc: DateTime<Utc>,
) -> Result<Vec<CalendarEvent>> {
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

    let resp = client
        .request(method, caldav_url)
        .basic_auth(username, Some(password.expose_secret()))
        .headers(headers)
        .body(body)
        .send()
        .await
        .with_context(|| format!("CalDAV REPORT to `{caldav_url}` failed"))?;
    if !resp.status().is_success() && resp.status().as_u16() != 207 {
        bail!("CalDAV REPORT returned HTTP {}", resp.status());
    }
    let xml = resp.text().await?;
    extract_events_from_caldav_xml(&xml, calendar_id, Some(username))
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
        let slice = &cursor[start..];
        let Some(end_rel) = slice.find("END:VCALENDAR") else {
            break;
        };
        let end = end_rel + "END:VCALENDAR".len();
        let ics_raw = slice[..end]
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&");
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
                let parsed = decode_raw_email(&raw)?;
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
    }
}
