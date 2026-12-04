#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use axum::body::Bytes;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::calendar::{CalendarEvent, compute_free_busy, expand_events};
use crate::policy::{
    CapabilityRing, OutboxActionKind, OutboxPayload, enforce_draft_hold_no_attendees, enforce_ring,
    normalize_email_addr,
};
use crate::sanitize::sanitize_untrusted_text;
use crate::store::{DraftRecord, OutboxEnqueuePolicy, Store};

pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

pub struct McpServer {
    store: Arc<Store>,
    ring: CapabilityRing,
    auto_approve_trusted: bool,
    trusted_recipients: Vec<String>,
}

impl McpServer {
    pub fn new(store: Arc<Store>, ring: CapabilityRing) -> Self {
        Self {
            store,
            ring,
            auto_approve_trusted: false,
            trusted_recipients: Vec::new(),
        }
    }

    pub fn with_trusted_recipients(mut self, trusted_recipients: Vec<String>) -> Self {
        self.trusted_recipients = trusted_recipients;
        self
    }

    pub fn with_trusted_auto_approve(
        mut self,
        enabled: bool,
        trusted_recipients: Vec<String>,
    ) -> Self {
        self.auto_approve_trusted = enabled;
        self.trusted_recipients = trusted_recipients;
        self
    }

    pub fn ring(&self) -> CapabilityRing {
        self.ring
    }

    pub fn auto_approve_trusted(&self) -> bool {
        self.auto_approve_trusted
    }

    pub fn trusted_recipients(&self) -> &[String] {
        &self.trusted_recipients
    }

    /// Returns the compact MCP tool definitions filtered strictly by `ring`.
    pub fn tools_for_ring(ring: CapabilityRing) -> Vec<Value> {
        let mut tools = vec![
            json!({
                "name": "mail_search",
                "description": "Search local sanitized emails via CJK-aware Turso FTS BM25. Returns snippets and alert counts.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                    },
                    "required": ["query"]
                }
            }),
            json!({
                "name": "mail_read_thread",
                "description": "Read a sanitized email thread framed in unspoofable untrusted-data boundaries.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "thread_id": { "type": "string" }
                    },
                    "required": ["thread_id"]
                }
            }),
            json!({
                "name": "mail_list_alerts",
                "description": "List emails and calendar invites where the deterministic sanitizer caught hidden CSS, invisible Unicode, or exfil attempts.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                    }
                }
            }),
            json!({
                "name": "calendar_agenda",
                "description": "List expanded calendar occurrences (RRULE/EXDATE/RECURRENCE-ID/DST aware) in a time range.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "from": { "type": "string", "description": "RFC3339 UTC start" },
                        "to": { "type": "string", "description": "RFC3339 UTC end" },
                        "days": { "type": "integer", "minimum": 1, "maximum": 90 }
                    }
                }
            }),
            json!({
                "name": "calendar_freebusy",
                "description": "Compute merged busy blocks and available meeting slots across all local calendars.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "from": { "type": "string" },
                        "to": { "type": "string" },
                        "min_slot_minutes": { "type": "integer", "minimum": 5, "maximum": 480 }
                    },
                    "required": ["from", "to"]
                }
            }),
            json!({
                "name": "audit_recent",
                "description": "Inspect recent entries from the append-only audit log.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                    }
                }
            }),
        ];

        if ring.allows(CapabilityRing::Organize) {
            tools.push(json!({
                "name": "mail_tag",
                "description": "Attach a tag to a message (reversible via undo_journal).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "message_id": { "type": "string" },
                        "tag": { "type": "string" }
                    },
                    "required": ["message_id", "tag"]
                }
            }));
            tools.push(json!({
                "name": "mail_archive",
                "description": "Archive a message reversibly via undo_journal. Permanent delete/EXPUNGE is disabled.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "message_id": { "type": "string" }
                    },
                    "required": ["message_id"]
                }
            }));
        }

        if ring.allows(CapabilityRing::Draft) {
            tools.push(json!({
                "name": "mail_stage_draft",
                "description": "Save a local email draft without sending.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "account": { "type": "string" },
                        "to": { "type": "array", "items": { "type": "string" } },
                        "subject": { "type": "string" },
                        "body": { "type": "string" },
                        "thread_id": { "type": "string" }
                    },
                    "required": ["account", "to", "subject", "body"]
                }
            }));
            tools.push(json!({
                "name": "calendar_tentative_hold",
                "description": "Create a local attendee-free TENTATIVE calendar hold. Rejects any ATTENDEE entries.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "calendar_id": { "type": "string" },
                        "summary": { "type": "string" },
                        "start": { "type": "string" },
                        "end": { "type": "string" },
                        "description": { "type": "string" },
                        "attendees": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["calendar_id", "summary", "start", "end"]
                }
            }));
            tools.push(json!({
                "name": "mail_calendar_schedule_assist",
                "description": "Cross-domain workflow: read sanitized email thread, compute multi-calendar free/busy, and stage an attendee-free tentative hold plus draft reply.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "thread_id": { "type": "string" },
                        "window_start": { "type": "string" },
                        "window_end": { "type": "string" },
                        "duration_minutes": { "type": "integer", "minimum": 15, "maximum": 240 },
                        "account": { "type": "string" },
                        "calendar_id": { "type": "string" }
                    },
                    "required": ["thread_id", "window_start", "window_end"]
                }
            }));
        }

        if ring.allows(CapabilityRing::Dispatch) {
            tools.push(json!({
                "name": "outbox_enqueue_send",
                "description": "Stage an immutable SHA-256-hashed outbound email or calendar RSVP for mandatory human approval. Cannot self-approve or execute.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "kind": { "type": "string", "enum": ["send_email", "reply_email", "calendar_invite", "calendar_rsvp"] },
                        "account": { "type": "string" },
                        "from": { "type": "string" },
                        "to": { "type": "array", "items": { "type": "string" } },
                        "cc": { "type": "array", "items": { "type": "string" } },
                        "bcc": { "type": "array", "items": { "type": "string" } },
                        "subject": { "type": "string" },
                        "body": { "type": "string" },
                        "in_reply_to": { "type": "string" },
                        "calendar_attendees": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["kind", "account", "from", "to", "subject", "body"]
                }
            }));
        }

        tools
    }

    pub fn tools_list_json_bytes(ring: CapabilityRing) -> usize {
        let payload = json!({ "tools": Self::tools_for_ring(ring) });
        serde_json::to_string(&payload).map_or(0, |s| s.len())
    }

    pub async fn handle_jsonrpc_request(&self, req: Value) -> Option<Value> {
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // JSON-RPC notifications (no `id`) receive no response body.
        if id.is_none() && method.starts_with("notifications/") {
            return None;
        }
        let resp_id = id.unwrap_or(Value::Null);

        match method {
            "initialize" => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(SUPPORTED_PROTOCOL_VERSIONS[0]);
                let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested) {
                    requested
                } else {
                    SUPPORTED_PROTOCOL_VERSIONS[0]
                };
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": resp_id,
                    "result": {
                        "protocolVersion": negotiated,
                        "capabilities": { "tools": {} },
                        "serverInfo": {
                            "name": "wardbox",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "wardbox": {
                            "ring": self.ring.as_str(),
                            "supportedProtocolVersions": SUPPORTED_PROTOCOL_VERSIONS
                        }
                    }
                }))
            }
            "ping" => Some(json!({
                "jsonrpc": "2.0",
                "id": resp_id,
                "result": {}
            })),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": resp_id,
                "result": {
                    "tools": Self::tools_for_ring(self.ring)
                }
            })),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.dispatch_tool(name, args).await {
                    Ok(result_val) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": resp_id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&result_val).unwrap_or_default()
                            }],
                            "isError": false
                        }
                    })),
                    Err(err) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": resp_id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": format!("ERROR: {err}")
                            }],
                            "isError": true
                        }
                    })),
                }
            }
            other => Some(json!({
                "jsonrpc": "2.0",
                "id": resp_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: `{other}`")
                }
            })),
        }
    }

    pub async fn dispatch_tool(&self, name: &str, args: Value) -> Result<Value> {
        let required = match name {
            "mail_search" | "mail_read_thread" | "mail_list_alerts" | "calendar_agenda"
            | "calendar_freebusy" | "audit_recent" => CapabilityRing::Read,
            "mail_tag" | "mail_archive" => CapabilityRing::Organize,
            "mail_stage_draft" | "calendar_tentative_hold" | "mail_calendar_schedule_assist" => {
                CapabilityRing::Draft
            }
            "outbox_enqueue_send" => CapabilityRing::Dispatch,
            unknown => bail!(
                "unknown or forbidden MCP tool `{unknown}` (approval, direct send, and permanent delete are never exposed via MCP)"
            ),
        };
        enforce_ring(self.ring, required, name)?;

        let result = match name {
            "mail_search" => self.tool_mail_search(&args).await,
            "mail_read_thread" => self.tool_mail_read_thread(&args).await,
            "mail_list_alerts" => self.tool_mail_list_alerts(&args).await,
            "calendar_agenda" => self.tool_calendar_agenda(&args).await,
            "calendar_freebusy" => self.tool_calendar_freebusy(&args).await,
            "audit_recent" => self.tool_audit_recent(&args).await,
            "mail_tag" => self.tool_mail_tag(&args).await,
            "mail_archive" => self.tool_mail_archive(&args).await,
            "mail_stage_draft" => self.tool_mail_stage_draft(&args).await,
            "calendar_tentative_hold" => self.tool_calendar_tentative_hold(&args).await,
            "mail_calendar_schedule_assist" => self.tool_schedule_assist(&args).await,
            "outbox_enqueue_send" => self.tool_outbox_enqueue_send(&args).await,
            _ => unreachable!(),
        };

        let status_label = if result.is_ok() { "ok" } else { "error" };
        let _ = self
            .store
            .append_audit(
                "mcp",
                self.ring.as_str(),
                name,
                args.get("thread_id")
                    .or_else(|| args.get("message_id"))
                    .or_else(|| args.get("query"))
                    .and_then(Value::as_str)
                    .unwrap_or("-"),
                json!({ "status": status_label }),
            )
            .await;

        result
    }

    async fn tool_mail_search(&self, args: &Value) -> Result<Value> {
        let query = req_str(args, "query")?;
        let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
        let hits = self.store.search_messages(query, limit).await?;
        Ok(json!({ "query": query, "count": hits.len(), "hits": hits }))
    }

    async fn tool_mail_read_thread(&self, args: &Value) -> Result<Value> {
        let thread_id = req_str(args, "thread_id")?;
        let msgs = self.store.get_thread(thread_id).await?;
        if msgs.is_empty() {
            bail!("thread `{thread_id}` not found");
        }
        let rendered: Vec<Value> = msgs
            .iter()
            .map(|m| {
                json!({
                    "id": m.id,
                    "thread_id": m.thread_id,
                    "folder": m.folder,
                    "subject": m.subject,
                    "sender": m.sender,
                    "recipients": m.recipients,
                    "date_iso": m.date_iso,
                    "framed_body": m.framed_text,
                    "alerts": m.alerts,
                    "tags": m.tags
                })
            })
            .collect();
        Ok(json!({ "thread_id": msgs[0].thread_id, "messages": rendered }))
    }

    async fn tool_mail_list_alerts(&self, args: &Value) -> Result<Value> {
        let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
        let mail_alerts = self.store.list_messages_with_alerts(limit).await?;
        let cal_events: Vec<_> = self
            .store
            .list_calendar_events()
            .await?
            .into_iter()
            .filter(|e| !e.alerts.is_empty())
            .collect();
        Ok(json!({
            "email_alerts": mail_alerts.iter().map(|m| json!({
                "id": m.id,
                "subject": m.subject,
                "sender": m.sender,
                "alerts": m.alerts
            })).collect::<Vec<_>>(),
            "calendar_alerts": cal_events.iter().map(|e| json!({
                "uid": e.uid,
                "calendar_id": e.calendar_id,
                "summary": e.summary,
                "is_external_unaccepted": e.is_external_unaccepted,
                "alerts": e.alerts
            })).collect::<Vec<_>>()
        }))
    }

    async fn tool_calendar_agenda(&self, args: &Value) -> Result<Value> {
        let days = args.get("days").and_then(Value::as_i64).unwrap_or(7);
        let from = match args.get("from").and_then(Value::as_str) {
            Some(s) => parse_rfc3339_utc(s)?,
            None => Utc::now(),
        };
        let to = match args.get("to").and_then(Value::as_str) {
            Some(s) => parse_rfc3339_utc(s)?,
            None => from + Duration::days(days),
        };
        let events = self.store.list_calendar_events().await?;
        let occs = expand_events(&events, from, to);
        Ok(json!({
            "from": from.to_rfc3339(),
            "to": to.to_rfc3339(),
            "count": occs.len(),
            "occurrences": occs
        }))
    }

    async fn tool_calendar_freebusy(&self, args: &Value) -> Result<Value> {
        let from = parse_rfc3339_utc(req_str(args, "from")?)?;
        let to = parse_rfc3339_utc(req_str(args, "to")?)?;
        let min_slot = args
            .get("min_slot_minutes")
            .and_then(Value::as_i64)
            .unwrap_or(30);
        let events = self.store.list_calendar_events().await?;
        let report = compute_free_busy(&events, from, to, min_slot);
        Ok(serde_json::to_value(report)?)
    }

    async fn tool_audit_recent(&self, args: &Value) -> Result<Value> {
        let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
        let entries = self.store.recent_audit(limit).await?;
        Ok(json!({ "count": entries.len(), "entries": entries }))
    }

    async fn tool_mail_tag(&self, args: &Value) -> Result<Value> {
        let message_id = req_str(args, "message_id")?;
        let tag = req_str(args, "tag")?;
        let entry = self.store.tag_message(message_id, tag, "mcp").await?;
        Ok(json!({
            "status": "tagged",
            "tx_id": entry.tx_id,
            "undo_command": format!("wardbox undo {}", entry.tx_id),
            "entry": entry
        }))
    }

    async fn tool_mail_archive(&self, args: &Value) -> Result<Value> {
        let message_id = req_str(args, "message_id")?;
        let entry = self.store.archive_message(message_id, "mcp").await?;
        Ok(json!({
            "status": "archived",
            "tx_id": entry.tx_id,
            "undo_command": format!("wardbox undo {}", entry.tx_id),
            "entry": entry
        }))
    }

    async fn tool_mail_stage_draft(&self, args: &Value) -> Result<Value> {
        let account = req_str(args, "account")?.to_string();
        let to = req_str_vec(args, "to")?;
        let subject = req_str(args, "subject")?.to_string();
        let body = req_str(args, "body")?.to_string();
        let thread_id = args
            .get("thread_id")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let draft = DraftRecord {
            id: format!("drf-{}", &Uuid::new_v4().to_string()[..8]),
            account_id: account,
            thread_id,
            to,
            subject,
            body,
            created_at: Utc::now().to_rfc3339(),
        };
        self.store.create_draft(&draft, "mcp").await?;
        Ok(json!({ "status": "draft_staged", "draft": draft }))
    }

    async fn tool_calendar_tentative_hold(&self, args: &Value) -> Result<Value> {
        let attendees = opt_str_vec(args, "attendees");
        enforce_draft_hold_no_attendees(&attendees)?;

        let calendar_id = req_str(args, "calendar_id")?;
        let summary_raw = req_str(args, "summary")?;
        let start = parse_rfc3339_utc(req_str(args, "start")?)?;
        let end = parse_rfc3339_utc(req_str(args, "end")?)?;
        if end <= start {
            bail!("calendar_tentative_hold requires `end` > `start`");
        }
        let desc_raw = args
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");

        let san_sum = sanitize_untrusted_text(summary_raw, "calendar_hold_summary");
        let san_desc = sanitize_untrusted_text(desc_raw, "calendar_hold_description");
        let uid = format!("hold-{}@wardbox.local", &Uuid::new_v4().to_string()[..8]);

        let event = CalendarEvent {
            uid: uid.clone(),
            calendar_id: calendar_id.to_string(),
            summary: san_sum.visible_text,
            framed_summary: san_sum.framed_text,
            description: san_desc.visible_text,
            framed_description: san_desc.framed_text,
            location: String::new(),
            start_utc: start,
            end_utc: end,
            timezone: "UTC".to_string(),
            rrule: None,
            exdates: vec![],
            recurrence_id: None,
            organizer: None,
            attendees: vec![],
            status: "TENTATIVE".to_string(),
            is_external_unaccepted: false,
            alerts: vec![],
        };
        self.store.upsert_calendar_event(&event).await?;
        Ok(json!({
            "status": "tentative_hold_staged",
            "attendees_sent": false,
            "event": event
        }))
    }

    /// Cross-domain scheduling assistant: reads sanitized email thread -> runs deterministic
    /// multi-calendar free/busy -> stages attendee-free tentative hold + draft reply.
    async fn tool_schedule_assist(&self, args: &Value) -> Result<Value> {
        let thread_id = req_str(args, "thread_id")?;
        let window_start = parse_rfc3339_utc(req_str(args, "window_start")?)?;
        let window_end = parse_rfc3339_utc(req_str(args, "window_end")?)?;
        let duration_minutes = args
            .get("duration_minutes")
            .and_then(Value::as_i64)
            .unwrap_or(45);
        let calendar_id = args
            .get("calendar_id")
            .and_then(Value::as_str)
            .unwrap_or("work");

        let msgs = self.store.get_thread(thread_id).await?;
        if msgs.is_empty() {
            bail!("thread `{thread_id}` not found");
        }
        let latest = msgs.last().expect("non-empty thread");
        let account = args
            .get("account")
            .and_then(Value::as_str)
            .unwrap_or(&latest.account_id);

        let events = self.store.list_calendar_events().await?;
        let fb = compute_free_busy(&events, window_start, window_end, duration_minutes);

        let Some(chosen) = fb.free_slots.first() else {
            return Ok(json!({
                "status": "no_slot_available",
                "thread_id": latest.thread_id,
                "subject": latest.subject,
                "free_busy": fb
            }));
        };

        let hold_start = chosen.start_utc;
        let hold_end = hold_start + Duration::minutes(duration_minutes);
        let hold_summary = format!("Tentative Hold: {}", latest.subject);
        let hold_uid = format!("hold-{}@wardbox.local", &Uuid::new_v4().to_string()[..8]);

        enforce_draft_hold_no_attendees(&[])?;

        let hold_event = CalendarEvent {
            uid: hold_uid.clone(),
            calendar_id: calendar_id.to_string(),
            summary: hold_summary.clone(),
            framed_summary: sanitize_untrusted_text(&hold_summary, "calendar_hold_summary")
                .framed_text,
            description: format!(
                "Attendee-free tentative hold staged for thread {}",
                latest.thread_id
            ),
            framed_description: sanitize_untrusted_text(
                &format!(
                    "Attendee-free tentative hold staged for thread {}",
                    latest.thread_id
                ),
                "calendar_hold_description",
            )
            .framed_text,
            location: String::new(),
            start_utc: hold_start,
            end_utc: hold_end,
            timezone: "UTC".to_string(),
            rrule: None,
            exdates: vec![],
            recurrence_id: None,
            organizer: None,
            attendees: vec![],
            status: "TENTATIVE".to_string(),
            is_external_unaccepted: false,
            alerts: vec![],
        };
        self.store.upsert_calendar_event(&hold_event).await?;

        let reply_to = normalize_email_addr(&latest.sender);
        let reply_subject = if latest.subject.to_ascii_lowercase().starts_with("re:") {
            latest.subject.clone()
        } else {
            format!("Re: {}", latest.subject)
        };
        let draft_body = format!(
            "Hi,\n\nI checked my calendars and have an open {duration_minutes}-minute slot:\n- {} to {}\n\nI've placed a local tentative hold on my calendar (no invite sent yet). Does this window work for you?",
            hold_start.to_rfc3339(),
            hold_end.to_rfc3339()
        );
        let draft = DraftRecord {
            id: format!("drf-{}", &Uuid::new_v4().to_string()[..8]),
            account_id: account.to_string(),
            thread_id: Some(latest.thread_id.clone()),
            to: vec![reply_to],
            subject: reply_subject,
            body: draft_body,
            created_at: Utc::now().to_rfc3339(),
        };
        self.store.create_draft(&draft, "mcp").await?;

        Ok(json!({
            "status": "scheduled_draft_and_hold",
            "thread_id": latest.thread_id,
            "sanitized_subject": latest.subject,
            "proposed_slot": {
                "start_utc": hold_start.to_rfc3339(),
                "end_utc": hold_end.to_rfc3339(),
                "duration_minutes": duration_minutes
            },
            "tentative_hold_uid": hold_uid,
            "attendees_sent": false,
            "draft": draft,
            "free_busy": fb
        }))
    }

    async fn tool_outbox_enqueue_send(&self, args: &Value) -> Result<Value> {
        let kind_str = req_str(args, "kind")?;
        let kind = match kind_str {
            "send_email" => OutboxActionKind::SendEmail,
            "reply_email" => OutboxActionKind::ReplyEmail,
            "calendar_invite" => OutboxActionKind::CalendarInvite,
            "calendar_rsvp" => OutboxActionKind::CalendarRsvp,
            other => bail!("unsupported outbox action kind `{other}`"),
        };
        let payload = OutboxPayload {
            kind,
            account: req_str(args, "account")?.to_string(),
            from: req_str(args, "from")?.to_string(),
            to: req_str_vec(args, "to")?,
            cc: opt_str_vec(args, "cc"),
            bcc: opt_str_vec(args, "bcc"),
            subject: req_str(args, "subject")?.to_string(),
            body: req_str(args, "body")?.to_string(),
            in_reply_to: args
                .get("in_reply_to")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            attachment_hashes: opt_str_vec(args, "attachment_hashes"),
            calendar_attendees: opt_str_vec(args, "calendar_attendees"),
        };
        let outcome = self
            .store
            .enqueue_outbox_action_with_policy(
                &payload,
                "mcp",
                OutboxEnqueuePolicy {
                    auto_approve_trusted: self.auto_approve_trusted,
                    trusted_recipients: &self.trusted_recipients,
                },
            )
            .await?;
        let pending = outcome.action;
        if outcome.auto_approved {
            Ok(json!({
                "status": "approved",
                "auto_approved": true,
                "approval_policy": outcome.approval_policy,
                "approved_by": pending.approved_by,
                "action_id": pending.id,
                "sha256_digest": pending.sha256_digest,
                "warnings": pending.warnings,
                "dispatch_cli": format!("wardbox outbox approve {} --digest {} --dispatch", pending.id, pending.sha256_digest),
                "approve_ui": "wardbox outbox ui"
            }))
        } else {
            Ok(json!({
                "status": "pending_human_approval",
                "auto_approved": false,
                "approval_policy": Value::Null,
                "auto_approve_denial": outcome.decision,
                "action_id": pending.id,
                "sha256_digest": pending.sha256_digest,
                "warnings": pending.warnings,
                "approve_cli": format!("wardbox outbox approve {} --digest {}", pending.id, pending.sha256_digest),
                "approve_ui": "wardbox outbox ui"
            }))
        }
    }
}

fn req_str<'a>(args: &'a Value, field: &str) -> Result<&'a str> {
    args.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("missing required string parameter `{field}`"))
}

fn req_str_vec(args: &Value, field: &str) -> Result<Vec<String>> {
    let arr = args
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("missing required string array `{field}`"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(s) = item.as_str() {
            out.push(s.to_string());
        }
    }
    if out.is_empty() {
        bail!("parameter `{field}` must contain at least one element");
    }
    Ok(out)
}

fn opt_str_vec(args: &Value, field: &str) -> Vec<String> {
    args.get(field)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_rfc3339_utc(raw: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw.trim())
        .map(|dt| dt.with_timezone(&Utc))
        .with_context(|| format!("invalid RFC3339 timestamp `{raw}`"))
}

/// Runs newline-delimited JSON-RPC 2.0 MCP server on stdin/stdout.
pub async fn serve_stdio(store: Arc<Store>, ring: CapabilityRing) -> Result<()> {
    serve_stdio_server(McpServer::new(store, ring)).await
}

/// Runs newline-delimited JSON-RPC 2.0 MCP server on stdin/stdout using a preconfigured `McpServer`.
pub async fn serve_stdio_server(server: McpServer) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {err}") }
                });
                let mut s = serde_json::to_string(&err_resp)?;
                s.push('\n');
                stdout.write_all(s.as_bytes()).await?;
                stdout.flush().await?;
                continue;
            }
        };
        if let Some(resp) = server.handle_jsonrpc_request(req).await {
            let mut s = serde_json::to_string(&resp)?;
            s.push('\n');
            stdout.write_all(s.as_bytes()).await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

const OAUTH_MAX_CLIENTS: usize = 256;
const OAUTH_MAX_CODES: usize = 256;
const OAUTH_MAX_TOKENS: usize = 256;
const OAUTH_CODE_TTL_SECONDS: i64 = 300;
const OAUTH_TOKEN_TTL_SECONDS: i64 = 3600;
const OAUTH_CONSENT_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

#[derive(Debug, Clone)]
struct RegisteredClient {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct AuthCodeRecord {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct AccessTokenRecord {
    expires_at: DateTime<Utc>,
}

#[derive(Default)]
struct OAuthStore {
    clients: HashMap<String, RegisteredClient>,
    auth_codes: HashMap<String, AuthCodeRecord>,
    access_tokens: HashMap<String, AccessTokenRecord>,
}

impl OAuthStore {
    fn prune_expired(&mut self, now: DateTime<Utc>) {
        self.auth_codes.retain(|_, rec| rec.expires_at > now);
        self.access_tokens.retain(|_, rec| rec.expires_at > now);
    }
}

#[derive(Clone)]
struct HttpMcpState {
    server: Arc<McpServer>,
    bearer_token: String,
    public_base_url: Option<String>,
    oauth: Arc<RwLock<OAuthStore>>,
}

#[derive(Debug, Deserialize)]
struct RegisterClientRequest {
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    #[serde(default)]
    response_type: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthorizeForm {
    #[serde(default)]
    response_type: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    unlock_token: String,
}

#[derive(Debug, Default, Deserialize)]
struct TokenRequest {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    code_verifier: String,
}

struct ValidatedAuthorizeParams {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    code_challenge: String,
    state: String,
    scope: String,
}

/// Constant-time byte comparison to prevent timing side-channels on bearer/CSRF tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_bearer_token() -> String {
    let u1 = Uuid::new_v4();
    let u2 = Uuid::new_v4();
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(u1.as_bytes());
    bytes[16..].copy_from_slice(u2.as_bytes());
    hex::encode(bytes)
}

fn normalize_public_base_url(public_base_url: Option<String>) -> Option<String> {
    public_base_url.and_then(|raw| {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn resolve_base_url(state: &HttpMcpState, headers: &HeaderMap) -> String {
    if let Some(ref base) = state.public_base_url {
        return base.clone();
    }
    if let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| {
            !h.is_empty()
                && h.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
                })
        })
    {
        let proto = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|p| *p == "https" || *p == "http")
            .unwrap_or("http");
        return format!("{proto}://{host}");
    }
    "http://127.0.0.1".to_string()
}

fn validate_redirect_uri(uri: &str) -> bool {
    let uri = uri.trim();
    if uri.is_empty()
        || uri.len() > 2048
        || uri.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'#')
    {
        return false;
    }
    if let Some(rest) = uri.strip_prefix("https://") {
        let authority = rest.split(['/', '?']).next().unwrap_or("");
        return !authority.is_empty()
            && !authority.contains('@')
            && authority.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
            });
    }
    if let Some(rest) = uri.strip_prefix("http://") {
        let authority = rest.split(['/', '?']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return false;
        }
        let (host, port_opt) = if let Some(after_bracket) = authority.strip_prefix("[::1]") {
            if after_bracket.is_empty() {
                ("[::1]", None)
            } else if let Some(port) = after_bracket.strip_prefix(':') {
                ("[::1]", Some(port))
            } else {
                return false;
            }
        } else if let Some((h, p)) = authority.split_once(':') {
            (h, Some(p))
        } else {
            (authority, None)
        };
        if let Some(port) = port_opt
            && (port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()))
        {
            return false;
        }
        return matches!(host, "127.0.0.1" | "localhost" | "[::1]");
    }
    false
}

fn is_valid_pkce_challenge(challenge: &str) -> bool {
    (43..=128).contains(&challenge.len())
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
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
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_form_urlencoded(body: &[u8]) -> HashMap<String, String> {
    let text = String::from_utf8_lossy(body);
    let mut map = HashMap::new();
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn oauth_html_response(status: StatusCode, body: String) -> Response {
    let mut resp = (status, Html(body)).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(OAUTH_CONSENT_CSP),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn render_oauth_consent_page(
    params: &ValidatedAuthorizeParams,
    ring: CapabilityRing,
    error_message: Option<&str>,
) -> String {
    let client_name = html_escape(&params.client_name);
    let client_id = html_escape(&params.client_id);
    let redirect_uri = html_escape(&params.redirect_uri);
    let code_challenge = html_escape(&params.code_challenge);
    let state_val = html_escape(&params.state);
    let scope_val = html_escape(&params.scope);
    let ring_name = html_escape(ring.as_str());
    let tool_count = McpServer::tools_for_ring(ring).len();

    let ring_summary = match ring {
        CapabilityRing::Read => {
            "Read-only mail search, sanitized thread reading, calendar agenda & free/busy. Zero write tools."
        }
        CapabilityRing::Organize => {
            "Read + reversible tag/archive mutations backed by undo_journal. Zero EXPUNGE or outbound send."
        }
        CapabilityRing::Draft => {
            "Read + organize + editable drafts & attendee-free tentative holds. Zero external emails or invites."
        }
        CapabilityRing::Dispatch => {
            "Read + organize + draft + SHA-256 HITL outbox staging. Outbound sends always require separate human approval."
        }
    };

    let error_block = match error_message {
        Some(msg) => format!(
            r#"<div class="alert" role="alert"><strong>Authorization failed:</strong> {}</div>"#,
            html_escape(msg)
        ),
        None => String::new(),
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize {client_name} — wardbox MCP</title>
<style>
:root {{
  color-scheme: light dark;
  --bg: #F3F5F7;
  --surface: #FFFFFF;
  --subtle: rgba(5, 54, 89, 0.055);
  --ink: #15110C;
  --muted: #5B6B7A;
  --accent: #0064E0;
  --accent-soft: rgba(0, 130, 251, 0.16);
  --badge-bg: #C5DDFC;
  --badge-ink: #042F97;
  --crit-bg: #FAC4BF;
  --crit-ink: #7B0210;
  --btn-bg: #1B1B1B;
  --btn-ink: #FFFFFF;
  --btn-hover: #333333;
  --dialog-shadow: 0 4px 6px rgba(0, 0, 0, 0.07), 0 12px 24px rgba(0, 0, 0, 0.11);
}}
@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: #17171A;
    --surface: #27272B;
    --subtle: rgba(255, 255, 255, 0.07);
    --ink: #EBEDF0;
    --muted: #9398A1;
    --accent: #52A8FF;
    --accent-soft: rgba(0, 130, 251, 0.24);
    --badge-bg: rgba(0, 130, 251, 0.24);
    --badge-ink: #AFD7FF;
    --crit-bg: rgba(235, 64, 52, 0.24);
    --crit-ink: #FFB2B8;
    --btn-bg: #FFFFFF;
    --btn-ink: #15110C;
    --btn-hover: #E5E7EB;
    --dialog-shadow: 0 4px 10px rgba(0, 0, 0, 0.34), 0 16px 32px rgba(0, 0, 0, 0.44);
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  background: var(--bg);
  color: var(--ink);
  font-family: "Figtree", -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", ui-sans-serif, system-ui, sans-serif;
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}}
.card {{
  width: 100%;
  max-width: 480px;
  background: var(--surface);
  border: 0;
  border-radius: 16px;
  padding: 28px;
  box-shadow: var(--dialog-shadow);
}}
.brand {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 18px;
}}
.brand-name {{
  font-weight: 600;
  font-size: 15px;
  letter-spacing: -0.015em;
}}
.badge {{
  display: inline-flex;
  align-items: center;
  padding: 3px 10px;
  border-radius: 9999px;
  font-size: 12px;
  font-weight: 500;
  background: var(--badge-bg);
  color: var(--badge-ink);
  border: 0;
}}
h1 {{
  margin: 0 0 8px;
  font-size: 22px;
  font-weight: 600;
  line-height: 1.25;
  letter-spacing: -0.02em;
}}
.lead {{
  margin: 0 0 18px;
  color: var(--muted);
}}
.meta {{
  background: var(--subtle);
  border: 0;
  border-radius: 12px;
  padding: 14px 16px;
  margin-bottom: 18px;
}}
.meta-row {{
  display: flex;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 8px;
  font-size: 13px;
}}
.meta-row:last-child {{ margin-bottom: 0; }}
.meta-key {{ color: var(--muted); flex-shrink: 0; }}
.meta-val {{
  font-family: "SF Mono", "JetBrains Mono", ui-monospace, monospace;
  font-size: 12px;
  word-break: break-all;
  text-align: right;
}}
.ring-note {{
  font-size: 13px;
  color: var(--muted);
  margin: 0 0 18px;
}}
.alert {{
  background: var(--crit-bg);
  color: var(--crit-ink);
  border: 0;
  border-radius: 12px;
  padding: 12px 14px;
  margin-bottom: 16px;
  font-size: 13px;
  font-weight: 500;
}}
label {{
  display: block;
  font-weight: 500;
  margin-bottom: 6px;
  font-size: 13.5px;
}}
input[type="password"] {{
  width: 100%;
  padding: 11px 14px;
  border: 0;
  border-radius: 10px;
  background: var(--subtle);
  color: var(--ink);
  font-family: "SF Mono", "JetBrains Mono", ui-monospace, monospace;
  font-size: 13px;
  margin-bottom: 16px;
  outline: none;
  transition: box-shadow 140ms ease;
}}
input[type="password"]:focus {{
  box-shadow: 0 0 0 2px var(--accent-soft);
}}
button {{
  width: 100%;
  height: 40px;
  padding: 0 16px;
  border: 0;
  border-radius: 10px;
  background: var(--btn-bg);
  color: var(--btn-ink);
  font-family: inherit;
  font-size: 14px;
  font-weight: 500;
  cursor: pointer;
  transition: background-color 140ms ease;
}}
button:hover {{
  background: var(--btn-hover);
}}
.foot {{
  margin-top: 16px;
  font-size: 12px;
  color: var(--muted);
  text-align: center;
}}
</style>
</head>
<body>
  <main class="card">
    <div class="brand">
      <span class="brand-name">wardbox MCP OAuth 2.1</span>
      <span class="badge">Ring: {ring_name} ({tool_count} tools)</span>
    </div>
    <h1>Approve Remote MCP Access</h1>
    <p class="lead"><strong>{client_name}</strong> is requesting PKCE-bound OAuth 2.1 access to your local wardbox MCP gateway.</p>
    {error_block}
    <div class="meta">
      <div class="meta-row"><span class="meta-key">Client</span><span class="meta-val">{client_name}</span></div>
      <div class="meta-row"><span class="meta-key">Client ID</span><span class="meta-val">{client_id}</span></div>
      <div class="meta-row"><span class="meta-key">Redirect URI</span><span class="meta-val">{redirect_uri}</span></div>
      <div class="meta-row"><span class="meta-key">Scope</span><span class="meta-val">wardbox:{ring_name}</span></div>
    </div>
    <p class="ring-note">{ring_summary}</p>
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="response_type" value="code">
      <input type="hidden" name="client_id" value="{client_id}">
      <input type="hidden" name="redirect_uri" value="{redirect_uri}">
      <input type="hidden" name="code_challenge" value="{code_challenge}">
      <input type="hidden" name="code_challenge_method" value="S256">
      <input type="hidden" name="state" value="{state_val}">
      <input type="hidden" name="scope" value="{scope_val}">
      <label for="unlock_token">Local Unlock Token (printed by wardbox mcp at startup)</label>
      <input id="unlock_token" name="unlock_token" type="password" autocomplete="off" required placeholder="Paste 64-char hex unlock token">
      <button type="submit">Approve &amp; Grant Ring `{ring_name}`</button>
    </form>
    <p class="foot">Zero JavaScript &middot; Strict CSP &middot; PKCE S256 &middot; No EXPUNGE or direct unapproved send tools</p>
  </main>
</body>
</html>"#
    )
}

struct AuthorizeInput<'a> {
    response_type: &'a str,
    client_id: &'a str,
    redirect_uri: &'a str,
    code_challenge: &'a str,
    code_challenge_method: &'a str,
    oauth_state: &'a str,
    scope: &'a str,
}

async fn validate_authorize_request(
    state: &HttpMcpState,
    input: AuthorizeInput<'_>,
) -> std::result::Result<ValidatedAuthorizeParams, (StatusCode, Value)> {
    if input.response_type != "code" {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({
                "error": "unsupported_response_type",
                "error_description": "only response_type=code is supported"
            }),
        ));
    }
    if input.code_challenge_method != "S256" {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_request",
                "error_description": "code_challenge_method must be S256"
            }),
        ));
    }
    if !is_valid_pkce_challenge(input.code_challenge) {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_request",
                "error_description": "missing or invalid PKCE S256 code_challenge"
            }),
        ));
    }

    let oauth = state.oauth.read().await;
    let Some(client) = oauth.clients.get(input.client_id) else {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_client",
                "error_description": "unknown client_id; register via POST /oauth/register first"
            }),
        ));
    };

    if !client.redirect_uris.iter().any(|u| u == input.redirect_uri) {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_redirect_uri",
                "error_description": "redirect_uri does not exactly match a registered URI for client_id"
            }),
        ));
    }

    Ok(ValidatedAuthorizeParams {
        client_id: client.client_id.clone(),
        client_name: client.client_name.clone(),
        redirect_uri: input.redirect_uri.to_string(),
        code_challenge: input.code_challenge.to_string(),
        state: input.oauth_state.to_string(),
        scope: if input.scope.trim().is_empty() {
            format!("wardbox:{}", state.server.ring().as_str())
        } else {
            input.scope.trim().to_string()
        },
    })
}

async fn is_authorized_bearer(state: &HttpMcpState, headers: &HeaderMap) -> bool {
    let Some(tok) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return false;
    };

    if constant_time_eq(tok.as_bytes(), state.bearer_token.as_bytes()) {
        return true;
    }

    let now = Utc::now();
    let oauth = state.oauth.read().await;
    let mut matched = false;
    for (issued_tok, rec) in &oauth.access_tokens {
        if rec.expires_at > now && constant_time_eq(tok.as_bytes(), issued_tok.as_bytes()) {
            matched = true;
        }
    }
    matched
}

fn unauthorized_mcp_response(state: &HttpMcpState, headers: &HeaderMap) -> Response {
    let base = resolve_base_url(state, headers);
    let challenge =
        format!("Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource\"");
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "missing or invalid Bearer token" })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&challenge) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    resp
}

pub fn build_http_router(store: Arc<Store>, ring: CapabilityRing, bearer_token: String) -> Router {
    build_http_router_with_public_url(store, ring, bearer_token, None)
}

pub fn build_http_router_with_public_url(
    store: Arc<Store>,
    ring: CapabilityRing,
    bearer_token: String,
    public_base_url: Option<String>,
) -> Router {
    build_http_router_for_server(
        Arc::new(McpServer::new(store, ring)),
        bearer_token,
        public_base_url,
    )
}

pub fn build_http_router_for_server(
    server: Arc<McpServer>,
    bearer_token: String,
    public_base_url: Option<String>,
) -> Router {
    let state = HttpMcpState {
        server,
        bearer_token,
        public_base_url: normalize_public_base_url(public_base_url),
        oauth: Arc::new(RwLock::new(OAuthStore::default())),
    };
    Router::new()
        .route("/mcp", post(handle_http_mcp).get(handle_http_mcp_get))
        .route("/healthz", get(handle_healthz))
        .route(
            "/.well-known/oauth-protected-resource",
            get(handle_oauth_protected_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(handle_oauth_protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(handle_oauth_authorization_server),
        )
        .route("/oauth/register", post(handle_oauth_register))
        .route(
            "/oauth/authorize",
            get(handle_oauth_authorize_get).post(handle_oauth_authorize_post),
        )
        .route("/oauth/token", post(handle_oauth_token))
        .with_state(state)
}

async fn handle_healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({ "status": "ok", "service": "wardbox-mcp" })),
    )
}

async fn handle_oauth_protected_resource(
    State(state): State<HttpMcpState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let base = resolve_base_url(&state, &headers);
    (
        StatusCode::OK,
        Json(json!({
            "resource": format!("{base}/mcp"),
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": [
                "wardbox:read",
                "wardbox:organize",
                "wardbox:draft",
                "wardbox:dispatch"
            ]
        })),
    )
}

async fn handle_oauth_authorization_server(
    State(state): State<HttpMcpState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let base = resolve_base_url(&state, &headers);
    (
        StatusCode::OK,
        Json(json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/oauth/authorize"),
            "token_endpoint": format!("{base}/oauth/token"),
            "registration_endpoint": format!("{base}/oauth/register"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"]
        })),
    )
}

async fn handle_oauth_register(
    State(state): State<HttpMcpState>,
    Json(req): Json<RegisterClientRequest>,
) -> Response {
    if req.redirect_uris.is_empty() || req.redirect_uris.len() > 16 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_redirect_uri",
                "error_description": "redirect_uris must contain between 1 and 16 URIs"
            })),
        )
            .into_response();
    }

    let mut normalized_uris = Vec::with_capacity(req.redirect_uris.len());
    for uri in &req.redirect_uris {
        let trimmed = uri.trim();
        if !validate_redirect_uri(trimmed) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_redirect_uri",
                    "error_description": "redirect_uris must be https:// or loopback http://127.0.0.1 / http://localhost"
                })),
            )
                .into_response();
        }
        normalized_uris.push(trimmed.to_string());
    }

    let client_name = req
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(128).collect::<String>())
        .unwrap_or_else(|| "MCP Client".to_string());

    let client_id = format!("wb_cli_{}", Uuid::new_v4().simple());
    let record = RegisteredClient {
        client_id: client_id.clone(),
        client_name: client_name.clone(),
        redirect_uris: normalized_uris.clone(),
        created_at: Utc::now(),
    };

    let mut oauth = state.oauth.write().await;
    if oauth.clients.len() >= OAUTH_MAX_CLIENTS
        && let Some(oldest_id) = oauth
            .clients
            .values()
            .min_by_key(|c| c.created_at)
            .map(|c| c.client_id.clone())
    {
        oauth.clients.remove(&oldest_id);
    }
    oauth.clients.insert(client_id.clone(), record);

    (
        StatusCode::CREATED,
        Json(json!({
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uris": normalized_uris,
            "token_endpoint_auth_method": "none"
        })),
    )
        .into_response()
}

async fn handle_oauth_authorize_get(
    State(state): State<HttpMcpState>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let validated = match validate_authorize_request(
        &state,
        AuthorizeInput {
            response_type: q.response_type.as_deref().unwrap_or(""),
            client_id: q.client_id.as_deref().unwrap_or(""),
            redirect_uri: q.redirect_uri.as_deref().unwrap_or(""),
            code_challenge: q.code_challenge.as_deref().unwrap_or(""),
            code_challenge_method: q.code_challenge_method.as_deref().unwrap_or(""),
            oauth_state: q.state.as_deref().unwrap_or(""),
            scope: q.scope.as_deref().unwrap_or(""),
        },
    )
    .await
    {
        Ok(v) => v,
        Err((status, body)) => return (status, Json(body)).into_response(),
    };

    let html = render_oauth_consent_page(&validated, state.server.ring(), None);
    oauth_html_response(StatusCode::OK, html)
}

async fn handle_oauth_authorize_post(
    State(state): State<HttpMcpState>,
    Form(form): Form<AuthorizeForm>,
) -> Response {
    let validated = match validate_authorize_request(
        &state,
        AuthorizeInput {
            response_type: &form.response_type,
            client_id: &form.client_id,
            redirect_uri: &form.redirect_uri,
            code_challenge: &form.code_challenge,
            code_challenge_method: &form.code_challenge_method,
            oauth_state: &form.state,
            scope: &form.scope,
        },
    )
    .await
    {
        Ok(v) => v,
        Err((status, body)) => return (status, Json(body)).into_response(),
    };

    if !constant_time_eq(
        form.unlock_token.trim().as_bytes(),
        state.bearer_token.as_bytes(),
    ) {
        let html = render_oauth_consent_page(
            &validated,
            state.server.ring(),
            Some("Invalid unlock token. Paste the exact token printed when wardbox mcp started."),
        );
        return oauth_html_response(StatusCode::UNAUTHORIZED, html);
    }

    let now = Utc::now();
    let code = format!("wb_code_{}", generate_bearer_token());
    {
        let mut oauth = state.oauth.write().await;
        oauth.prune_expired(now);
        if oauth.auth_codes.len() >= OAUTH_MAX_CODES
            && let Some(oldest_code) = oauth
                .auth_codes
                .iter()
                .min_by_key(|(_, rec)| rec.expires_at)
                .map(|(k, _)| k.clone())
        {
            oauth.auth_codes.remove(&oldest_code);
        }
        oauth.auth_codes.insert(
            code.clone(),
            AuthCodeRecord {
                client_id: validated.client_id,
                redirect_uri: validated.redirect_uri.clone(),
                code_challenge: validated.code_challenge,
                expires_at: now + Duration::seconds(OAUTH_CODE_TTL_SECONDS),
            },
        );
    }

    let sep = if validated.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };
    let mut location = format!(
        "{}{sep}code={}",
        validated.redirect_uri,
        percent_encode(&code)
    );
    if !validated.state.is_empty() {
        location.push_str(&format!("&state={}", percent_encode(&validated.state)));
    }

    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(loc) = HeaderValue::from_str(&location) {
        resp.headers_mut().insert(header::LOCATION, loc);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn handle_oauth_token(
    State(state): State<HttpMcpState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let req: TokenRequest = if content_type
        .to_ascii_lowercase()
        .contains("application/json")
        || body.first().copied() == Some(b'{')
    {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "invalid_request",
                        "error_description": "malformed JSON token request body"
                    })),
                )
                    .into_response();
            }
        }
    } else {
        let mut fields = parse_form_urlencoded(&body);
        TokenRequest {
            grant_type: fields.remove("grant_type").unwrap_or_default(),
            code: fields.remove("code").unwrap_or_default(),
            redirect_uri: fields.remove("redirect_uri").unwrap_or_default(),
            client_id: fields.remove("client_id").unwrap_or_default(),
            code_verifier: fields.remove("code_verifier").unwrap_or_default(),
        }
    };

    if req.grant_type != "authorization_code" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "unsupported_grant_type",
                "error_description": "only grant_type=authorization_code is supported"
            })),
        )
            .into_response();
    }

    if req.code.is_empty()
        || req.redirect_uri.is_empty()
        || req.client_id.is_empty()
        || req.code_verifier.is_empty()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_request",
                "error_description": "code, redirect_uri, client_id, and code_verifier are required"
            })),
        )
            .into_response();
    }

    let now = Utc::now();
    let mut oauth = state.oauth.write().await;
    oauth.prune_expired(now);

    let Some(rec) = oauth.auth_codes.get(&req.code).cloned() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_grant",
                "error_description": "authorization code is invalid, already used, or expired"
            })),
        )
            .into_response();
    };

    if rec.expires_at <= now
        || rec.client_id != req.client_id
        || rec.redirect_uri != req.redirect_uri
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_grant",
                "error_description": "authorization code does not match client_id or redirect_uri"
            })),
        )
            .into_response();
    }

    let computed_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(req.code_verifier.as_bytes()));
    if !constant_time_eq(computed_challenge.as_bytes(), rec.code_challenge.as_bytes()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_grant",
                "error_description": "PKCE S256 code_verifier mismatch"
            })),
        )
            .into_response();
    }

    // Burn the one-time authorization code after successful PKCE verification.
    oauth.auth_codes.remove(&req.code);

    let access_token = format!("wb_tok_{}", generate_bearer_token());
    if oauth.access_tokens.len() >= OAUTH_MAX_TOKENS
        && let Some(oldest_tok) = oauth
            .access_tokens
            .iter()
            .min_by_key(|(_, r)| r.expires_at)
            .map(|(k, _)| k.clone())
    {
        oauth.access_tokens.remove(&oldest_tok);
    }
    oauth.access_tokens.insert(
        access_token.clone(),
        AccessTokenRecord {
            expires_at: now + Duration::seconds(OAUTH_TOKEN_TTL_SECONDS),
        },
    );

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": OAUTH_TOKEN_TTL_SECONDS,
            "scope": format!("wardbox:{}", state.server.ring().as_str())
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

async fn handle_http_mcp_get(State(state): State<HttpMcpState>, headers: HeaderMap) -> Response {
    if !is_authorized_bearer(&state, &headers).await {
        return unauthorized_mcp_response(&state, &headers);
    }

    let wants_sse = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/event-stream"));

    if wants_sse {
        let mut resp = StatusCode::METHOD_NOT_ALLOWED.into_response();
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return resp;
    }

    let base = resolve_base_url(&state, &headers);
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "wardbox-mcp",
            "transport": "streamable-http",
            "endpoint": format!("{base}/mcp"),
            "ring": state.server.ring().as_str(),
            "supported_protocol_versions": SUPPORTED_PROTOCOL_VERSIONS
        })),
    )
        .into_response()
}

async fn handle_http_mcp(
    State(state): State<HttpMcpState>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    if !is_authorized_bearer(&state, &headers).await {
        return unauthorized_mcp_response(&state, &headers);
    }

    match state.server.handle_jsonrpc_request(req).await {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

pub async fn serve_http(
    store: Arc<Store>,
    ring: CapabilityRing,
    addr: SocketAddr,
    bearer_token: String,
    public_base_url: Option<String>,
) -> Result<()> {
    serve_http_server(
        Arc::new(McpServer::new(store, ring)),
        addr,
        bearer_token,
        public_base_url,
    )
    .await
}

pub async fn serve_http_server(
    server: Arc<McpServer>,
    addr: SocketAddr,
    bearer_token: String,
    public_base_url: Option<String>,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind Streamable HTTP MCP server on {addr}"))?;
    let actual = listener.local_addr()?;
    let effective_base =
        normalize_public_base_url(public_base_url).unwrap_or_else(|| format!("http://{actual}"));
    let ring = server.ring();
    let auto_approve_msg = if server.auto_approve_trusted() {
        format!("enabled ({} rule(s))", server.trusted_recipients().len())
    } else {
        "disabled".to_string()
    };
    let router =
        build_http_router_for_server(server, bearer_token.clone(), Some(effective_base.clone()));
    eprintln!("wardbox MCP Streamable HTTP listening on http://{actual}/mcp");
    eprintln!("Public base URL: {effective_base}");
    eprintln!("OAuth 2.1 discovery: {effective_base}/.well-known/oauth-protected-resource");
    eprintln!(
        "Ring: {} | Auto-approve trusted: {auto_approve_msg} | Unlock / Bearer token: {bearer_token}",
        ring.as_str()
    );
    axum::serve(listener, router).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_list_schema_is_compact_under_12kb_and_filtered_by_ring() {
        let read_tools = McpServer::tools_for_ring(CapabilityRing::Read);
        let org_tools = McpServer::tools_for_ring(CapabilityRing::Organize);
        let draft_tools = McpServer::tools_for_ring(CapabilityRing::Draft);
        let dispatch_tools = McpServer::tools_for_ring(CapabilityRing::Dispatch);

        assert_eq!(read_tools.len(), 6);
        assert_eq!(org_tools.len(), 8);
        assert_eq!(draft_tools.len(), 11);
        assert_eq!(dispatch_tools.len(), 12);

        let bytes = McpServer::tools_list_json_bytes(CapabilityRing::Dispatch);
        assert!(
            bytes < 12 * 1024,
            "MCP tools/list schema must stay strictly < 12 KB, got {bytes} bytes"
        );

        // Ensure no delete/expunge/approve tool exists in any ring
        for t in &dispatch_tools {
            let name = t["name"].as_str().unwrap();
            assert!(!name.contains("delete"));
            assert!(!name.contains("expunge"));
            assert!(!name.contains("approve"));
        }
    }

    #[tokio::test]
    async fn negotiates_supported_protocol_versions() {
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let srv = McpServer::new(store, CapabilityRing::Read);

        for ver in SUPPORTED_PROTOCOL_VERSIONS {
            let resp = srv
                .handle_jsonrpc_request(json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": ver }
                }))
                .await
                .unwrap();
            assert_eq!(resp["result"]["protocolVersion"], *ver);
        }
    }

    #[tokio::test]
    async fn mcp_auto_approve_trusted_off_by_default_even_with_allowlist() {
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let srv = McpServer::new(store.clone(), CapabilityRing::Dispatch)
            .with_trusted_recipients(vec!["bob@partner.dev".into()]);
        assert!(!srv.auto_approve_trusted());

        let resp = srv
            .handle_jsonrpc_request(json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "outbox_enqueue_send",
                    "arguments": {
                        "kind": "send_email",
                        "account": "work",
                        "from": "alice@company.com",
                        "to": ["bob@partner.dev"],
                        "subject": "Status",
                        "body": "Clean update"
                    }
                }
            }))
            .await
            .unwrap();
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["status"], "pending_human_approval");
        assert_eq!(parsed["auto_approved"], false);
        assert!(parsed["approval_policy"].is_null());

        let action_id = parsed["action_id"].as_str().unwrap();
        let item = store.get_outbox_item(action_id).await.unwrap();
        assert_eq!(item.status, "pending");
        assert_eq!(item.approved_by, None);
    }
}
