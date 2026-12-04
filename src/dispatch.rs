#![forbid(unsafe_code)]

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use chrono::Utc;
use lettre::message::header::ContentType;
use lettre::message::{Mailbox, Message};
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};

use crate::config::{AccountConfig, should_bypass_proxy};
use crate::policy::normalize_email_addr;
use crate::store::{PendingAction, Store};
use crate::sync::{
    build_http_client, exchange_oauth_refresh_token, extract_jmap_session_endpoints,
    fetch_jmap_session,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchReceipt {
    pub outbox_id: String,
    pub sha256_digest: String,
    pub protocol: String,
    pub transport_info: String,
    pub remote_id: Option<String>,
    pub dispatched_at: String,
}

/// Dispatches a human-approved, SHA-256-verified outbox item over JMAP or SMTP.
/// Refuses any item that is not `approved` or fails canonical SHA-256 verification.
pub async fn dispatch_outbox_item(
    store: &Store,
    account: &AccountConfig,
    item: &PendingAction,
    actor: &str,
) -> Result<DispatchReceipt> {
    dispatch_outbox_item_with_fnox_config(store, account, item, actor, None).await
}

/// Same as `dispatch_outbox_item`, with optional explicit `fnox.toml` path for deterministic tests.
pub async fn dispatch_outbox_item_with_fnox_config(
    store: &Store,
    account: &AccountConfig,
    item: &PendingAction,
    actor: &str,
    fnox_config: Option<&Path>,
) -> Result<DispatchReceipt> {
    account.validate()?;

    // Ring 4 hard invariant: NEVER dispatch unless human-approved and SHA-256 intact.
    if item.status != "approved" {
        bail!(
            "refusing dispatch for outbox item `{}`: status is `{}`, must be `approved`",
            item.id,
            item.status
        );
    }
    let recomputed = item.payload.canonical_sha256();
    if recomputed != item.sha256_digest {
        bail!(
            "refusing dispatch for outbox item `{}`: SHA-256 integrity mismatch (stored={}, recomputed={})",
            item.id,
            item.sha256_digest,
            recomputed
        );
    }

    // Re-verify fresh persisted state from Turso to prevent stale/replayed dispatch.
    let fresh = store.get_outbox_item(&item.id).await?;
    if fresh.status != "approved" {
        bail!(
            "refusing dispatch for outbox item `{}`: persisted status is `{}`, must be `approved`",
            fresh.id,
            fresh.status
        );
    }
    if fresh.sha256_digest != item.sha256_digest
        || fresh.payload.canonical_sha256() != fresh.sha256_digest
    {
        bail!(
            "refusing dispatch for outbox item `{}`: persisted payload digest mismatch",
            fresh.id
        );
    }

    let (protocol, transport_info, remote_id) = if account.effective_jmap_url().is_some() {
        dispatch_via_jmap(account, &fresh, fnox_config).await?
    } else if account.effective_smtp_host().is_some() {
        dispatch_via_smtp(account, &fresh, fnox_config).await?
    } else {
        bail!(
            "account `{}` has neither jmap_url nor smtp_host configured for outbound dispatch",
            account.id
        );
    };

    let updated = store
        .mark_outbox_dispatched(&fresh.id, &transport_info, actor)
        .await?;

    Ok(DispatchReceipt {
        outbox_id: updated.id,
        sha256_digest: updated.sha256_digest,
        protocol,
        transport_info,
        remote_id,
        dispatched_at: updated
            .decided_at
            .unwrap_or_else(|| Utc::now().to_rfc3339()),
    })
}

fn jmap_address_obj(raw: &str) -> serde_json::Value {
    let trimmed = raw.trim();
    if let (Some(lt), Some(gt)) = (trimmed.find('<'), trimmed.rfind('>'))
        && lt < gt
    {
        let name = trimmed[..lt].trim().trim_matches('"');
        let email = trimmed[lt + 1..gt].trim();
        if !name.is_empty() {
            return serde_json::json!({ "name": name, "email": email });
        }
        return serde_json::json!({ "email": email });
    }
    serde_json::json!({ "email": trimmed })
}

async fn dispatch_via_jmap(
    account: &AccountConfig,
    item: &PendingAction,
    fnox_config: Option<&Path>,
) -> Result<(String, String, Option<String>)> {
    let jmap_url = account
        .effective_jmap_url()
        .ok_or_else(|| anyhow!("account `{}` has no jmap_url configured", account.id))?;
    let token = account.resolve_secret_with_fnox_config(fnox_config)?;
    let client = build_http_client(account.proxy_url.as_deref())?;

    let session = fetch_jmap_session(&client, jmap_url, &token).await?;
    let (api_url, jmap_account_id) = extract_jmap_session_endpoints(&session)?;

    let from_addr = if item.payload.from.trim().is_empty() {
        account.email.as_str()
    } else {
        item.payload.from.as_str()
    };

    // Best-effort lookup of drafts/sent mailbox and identity IDs.
    let lookup_body = serde_json::json!({
        "using": [
            "urn:ietf:params:jmap:core",
            "urn:ietf:params:jmap:mail",
            "urn:ietf:params:jmap:submission"
        ],
        "methodCalls": [
            ["Mailbox/get", { "accountId": jmap_account_id, "properties": ["id", "role"] }, "m0"],
            ["Identity/get", { "accountId": jmap_account_id, "properties": ["id", "email"] }, "i0"]
        ]
    });
    let mut drafts_mailbox_id = "drafts".to_string();
    let mut identity_id = jmap_account_id.clone();
    if let Ok(resp) = client
        .post(&api_url)
        .bearer_auth(token.expose_secret())
        .json(&lookup_body)
        .send()
        .await
        && resp.status().is_success()
        && let Ok(val) = resp.json::<serde_json::Value>().await
        && let Some(responses) = val.get("methodResponses").and_then(|v| v.as_array())
    {
        for r in responses {
            let name = r.get(0).and_then(|v| v.as_str()).unwrap_or("");
            let list = r
                .get(1)
                .and_then(|v| v.get("list"))
                .and_then(|v| v.as_array());
            if name == "Mailbox/get"
                && let Some(mboxes) = list
            {
                if let Some(id) = mboxes
                    .iter()
                    .find(|m| m.get("role").and_then(|v| v.as_str()) == Some("drafts"))
                    .or_else(|| {
                        mboxes
                            .iter()
                            .find(|m| m.get("role").and_then(|v| v.as_str()) == Some("sent"))
                    })
                    .and_then(|m| m.get("id"))
                    .and_then(|v| v.as_str())
                {
                    drafts_mailbox_id = id.to_string();
                }
            } else if name == "Identity/get"
                && let Some(ids) = list
            {
                let target = normalize_email_addr(from_addr);
                if let Some(id) = ids
                    .iter()
                    .find(|i| {
                        i.get("email")
                            .and_then(|v| v.as_str())
                            .map(|e| normalize_email_addr(e) == target)
                            .unwrap_or(false)
                    })
                    .or_else(|| ids.first())
                    .and_then(|i| i.get("id"))
                    .and_then(|v| v.as_str())
                {
                    identity_id = id.to_string();
                }
            }
        }
    }

    // 1. Email/set
    let mut email_obj = serde_json::json!({
        "mailboxIds": { drafts_mailbox_id: true },
        "from": [jmap_address_obj(from_addr)],
        "to": item.payload.to.iter().map(|a| jmap_address_obj(a)).collect::<Vec<_>>(),
        "subject": item.payload.subject,
        "textBody": [{ "partId": "body", "type": "text/plain" }],
        "bodyValues": {
            "body": { "value": item.payload.body }
        }
    });
    if !item.payload.cc.is_empty() {
        email_obj["cc"] = serde_json::Value::Array(
            item.payload
                .cc
                .iter()
                .map(|a| jmap_address_obj(a))
                .collect(),
        );
    }
    if !item.payload.bcc.is_empty() {
        email_obj["bcc"] = serde_json::Value::Array(
            item.payload
                .bcc
                .iter()
                .map(|a| jmap_address_obj(a))
                .collect(),
        );
    }
    if let Some(irt) = item
        .payload
        .in_reply_to
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        email_obj["inReplyTo"] = serde_json::json!([irt]);
    }

    let email_set_body = serde_json::json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [
            [
                "Email/set",
                {
                    "accountId": jmap_account_id,
                    "create": { "outbox-1": email_obj }
                },
                "e0"
            ]
        ]
    });
    let email_resp = client
        .post(&api_url)
        .bearer_auth(token.expose_secret())
        .json(&email_set_body)
        .send()
        .await
        .with_context(|| format!("JMAP Email/set request to `{api_url}` failed"))?;
    if !email_resp.status().is_success() {
        bail!("JMAP Email/set returned HTTP {}", email_resp.status());
    }
    let email_json: serde_json::Value = email_resp
        .json()
        .await
        .context("failed parsing JMAP Email/set JSON")?;
    let email_res = email_json
        .get("methodResponses")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get(0).and_then(|n| n.as_str()) == Some("Email/set"))
        })
        .and_then(|r| r.get(1))
        .ok_or_else(|| anyhow!("JMAP response missing Email/set result"))?;
    if let Some(not_created) = email_res.get("notCreated").and_then(|v| v.as_object())
        && !not_created.is_empty()
    {
        bail!("JMAP Email/set rejected creation: {not_created:?}");
    }
    let created_email_id = email_res
        .get("created")
        .and_then(|c| c.get("outbox-1"))
        .and_then(|o| o.get("id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("JMAP Email/set did not return created email id"))?
        .to_string();

    // 2. EmailSubmission/set
    let rcpt_to: Vec<serde_json::Value> = item
        .payload
        .to
        .iter()
        .chain(item.payload.cc.iter())
        .chain(item.payload.bcc.iter())
        .map(|addr| serde_json::json!({ "email": normalize_email_addr(addr) }))
        .collect();
    let sub_body = serde_json::json!({
        "using": [
            "urn:ietf:params:jmap:core",
            "urn:ietf:params:jmap:mail",
            "urn:ietf:params:jmap:submission"
        ],
        "methodCalls": [
            [
                "EmailSubmission/set",
                {
                    "accountId": jmap_account_id,
                    "create": {
                        "sub-1": {
                            "identityId": identity_id,
                            "emailId": created_email_id,
                            "envelope": {
                                "mailFrom": { "email": normalize_email_addr(from_addr) },
                                "rcptTo": rcpt_to
                            }
                        }
                    }
                },
                "s0"
            ]
        ]
    });
    let sub_resp = client
        .post(&api_url)
        .bearer_auth(token.expose_secret())
        .json(&sub_body)
        .send()
        .await
        .with_context(|| format!("JMAP EmailSubmission/set request to `{api_url}` failed"))?;
    if !sub_resp.status().is_success() {
        bail!(
            "JMAP EmailSubmission/set returned HTTP {}",
            sub_resp.status()
        );
    }
    let sub_json: serde_json::Value = sub_resp
        .json()
        .await
        .context("failed parsing JMAP EmailSubmission/set JSON")?;
    let sub_res = sub_json
        .get("methodResponses")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get(0).and_then(|n| n.as_str()) == Some("EmailSubmission/set"))
        })
        .and_then(|r| r.get(1))
        .ok_or_else(|| anyhow!("JMAP response missing EmailSubmission/set result"))?;
    if let Some(not_created) = sub_res.get("notCreated").and_then(|v| v.as_object())
        && !not_created.is_empty()
    {
        bail!("JMAP EmailSubmission/set rejected submission: {not_created:?}");
    }
    let submission_id = sub_res
        .get("created")
        .and_then(|c| c.get("sub-1"))
        .and_then(|o| o.get("id"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or(Some(created_email_id.clone()));

    let transport_info = format!(
        "jmap:{api_url} (email_id={created_email_id}, submission_id={})",
        submission_id.as_deref().unwrap_or("-")
    );
    Ok(("jmap".to_string(), transport_info, submission_id))
}

fn parse_mailbox(raw: &str) -> Result<Mailbox> {
    raw.trim()
        .parse::<Mailbox>()
        .with_context(|| format!("invalid RFC 5322 email address `{raw}`"))
}

async fn dispatch_via_smtp(
    account: &AccountConfig,
    item: &PendingAction,
    fnox_config: Option<&Path>,
) -> Result<(String, String, Option<String>)> {
    let host = account
        .effective_smtp_host()
        .ok_or_else(|| anyhow!("account `{}` has no smtp_host configured", account.id))?;
    let port = account.effective_smtp_port();
    let use_tls = account.effective_smtp_tls();

    if !use_tls && !should_bypass_proxy(host) {
        bail!("refusing plaintext SMTP dispatch to non-loopback host `{host}`");
    }

    let from_raw = if item.payload.from.trim().is_empty() {
        account.email.as_str()
    } else {
        item.payload.from.as_str()
    };

    let mut builder = Message::builder()
        .from(parse_mailbox(from_raw)?)
        .subject(&item.payload.subject);

    if item.payload.to.is_empty() && item.payload.cc.is_empty() && item.payload.bcc.is_empty() {
        bail!(
            "outbox item `{}` has no recipients (to/cc/bcc all empty)",
            item.id
        );
    }
    for addr in &item.payload.to {
        builder = builder.to(parse_mailbox(addr)?);
    }
    for addr in &item.payload.cc {
        builder = builder.cc(parse_mailbox(addr)?);
    }
    for addr in &item.payload.bcc {
        builder = builder.bcc(parse_mailbox(addr)?);
    }
    if let Some(irt) = item
        .payload
        .in_reply_to
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        builder = builder.in_reply_to(irt.to_string());
    }

    let email = builder
        .header(ContentType::TEXT_PLAIN)
        .body(item.payload.body.clone())
        .context("failed building RFC 5322 SMTP message")?;

    let mut transport_builder = if !use_tls {
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host).port(port)
    } else if port == 465 {
        AsyncSmtpTransport::<Tokio1Executor>::relay(host)
            .with_context(|| format!("failed creating implicit-TLS SMTP transport for `{host}`"))?
            .port(port)
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
            .with_context(|| format!("failed creating STARTTLS SMTP transport for `{host}`"))?
            .port(port)
    };

    if let Some((client_id, client_secret, refresh_token)) =
        account.resolve_oauth_creds(fnox_config)?
    {
        let tokens = exchange_oauth_refresh_token(
            client_id.expose_secret(),
            client_secret.expose_secret(),
            refresh_token.expose_secret(),
            Some(account.effective_oauth_token_url()),
            account.proxy_url.as_deref(),
        )
        .await?;
        transport_builder = transport_builder
            .credentials(Credentials::new(account.email.clone(), tokens.access_token))
            .authentication(vec![Mechanism::Xoauth2]);
    } else if account.secret_ref.is_some() {
        let secret = account.resolve_secret_with_fnox_config(fnox_config)?;
        transport_builder = transport_builder.credentials(Credentials::new(
            account.email.clone(),
            secret.expose_secret().to_string(),
        ));
    } else if use_tls {
        bail!(
            "account `{}` has no secret_ref or OAuth credentials configured for TLS SMTP dispatch",
            account.id
        );
    }

    let mailer = transport_builder.build();
    let response = mailer
        .send(email)
        .await
        .with_context(|| format!("SMTP dispatch via {host}:{port} failed"))?;

    let code = response.code().to_string();
    let msg = response.message().collect::<Vec<_>>().join(" ");
    let transport_info = format!(
        "smtp://{host}:{port} (tls={use_tls}, code={code}, reply={})",
        msg.trim()
    );
    Ok(("smtp".to_string(), transport_info, Some(code)))
}
