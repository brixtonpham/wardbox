#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

use crate::calendar::{CalendarEvent, compute_free_busy, expand_events};
use crate::policy::{
    CapabilityRing, OutboxActionKind, OutboxPayload, enforce_draft_hold_no_attendees, enforce_ring,
    normalize_email_addr,
};
use crate::sanitize::sanitize_untrusted_text;
use crate::store::{DraftRecord, Store};

pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

pub struct McpServer {
    store: Arc<Store>,
    ring: CapabilityRing,
}

impl McpServer {
    pub fn new(store: Arc<Store>, ring: CapabilityRing) -> Self {
        Self { store, ring }
    }

    pub fn ring(&self) -> CapabilityRing {
        self.ring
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
        let pending = self.store.enqueue_outbox_action(&payload, "mcp").await?;
        Ok(json!({
            "status": "pending_human_approval",
            "action_id": pending.id,
            "sha256_digest": pending.sha256_digest,
            "warnings": pending.warnings,
            "approve_cli": format!("wardbox outbox approve {} --digest {}", pending.id, pending.sha256_digest),
            "approve_ui": "wardbox outbox ui"
        }))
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
    let server = McpServer::new(store, ring);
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

#[derive(Clone)]
struct HttpMcpState {
    server: Arc<McpServer>,
    bearer_token: String,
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

pub fn build_http_router(store: Arc<Store>, ring: CapabilityRing, bearer_token: String) -> Router {
    let state = HttpMcpState {
        server: Arc::new(McpServer::new(store, ring)),
        bearer_token,
    };
    Router::new()
        .route("/mcp", post(handle_http_mcp))
        .route("/healthz", get(handle_healthz))
        .with_state(state)
}

async fn handle_healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({ "status": "ok", "service": "wardbox-mcp" })),
    )
}

async fn handle_http_mcp(
    State(state): State<HttpMcpState>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let auth_ok = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|tok| constant_time_eq(tok.as_bytes(), state.bearer_token.as_bytes()));

    if !auth_ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or invalid Bearer token" })),
        )
            .into_response();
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
) -> Result<()> {
    let router = build_http_router(store, ring, bearer_token.clone());
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind Streamable HTTP MCP server on {addr}"))?;
    let actual = listener.local_addr()?;
    eprintln!("wardbox MCP Streamable HTTP listening on http://{actual}/mcp");
    eprintln!("Ring: {} | Bearer token: {bearer_token}", ring.as_str());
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
}
