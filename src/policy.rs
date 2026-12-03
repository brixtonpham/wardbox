#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use anyhow::{Result, bail};
use clap::ValueEnum;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum CapabilityRing {
    Read,
    Organize,
    Draft,
    Dispatch,
}

impl CapabilityRing {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Organize => "organize",
            Self::Draft => "draft",
            Self::Dispatch => "dispatch",
        }
    }

    pub fn allows(self, required: Self) -> bool {
        self >= required
    }
}

impl fmt::Display for CapabilityRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CapabilityRing {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read" => Ok(Self::Read),
            "organize" => Ok(Self::Organize),
            "draft" => Ok(Self::Draft),
            "dispatch" => Ok(Self::Dispatch),
            other => bail!(
                "unknown capability ring `{other}`; expected one of read, organize, draft, dispatch"
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxActionKind {
    SendEmail,
    ReplyEmail,
    CalendarInvite,
    CalendarRsvp,
}

impl OutboxActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SendEmail => "send_email",
            Self::ReplyEmail => "reply_email",
            Self::CalendarInvite => "calendar_invite",
            Self::CalendarRsvp => "calendar_rsvp",
        }
    }
}

impl fmt::Display for OutboxActionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskSeverity {
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskWarning {
    pub code: String,
    pub severity: RiskSeverity,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxPayload {
    pub kind: OutboxActionKind,
    pub account: String,
    pub from: String,
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default)]
    pub bcc: Vec<String>,
    pub subject: String,
    pub body: String,
    #[serde(default)]
    pub in_reply_to: Option<String>,
    #[serde(default)]
    pub attachment_hashes: Vec<String>,
    #[serde(default)]
    pub calendar_attendees: Vec<String>,
}

impl OutboxPayload {
    /// Computes a deterministic canonical SHA-256 hex digest over all security-relevant fields.
    pub fn canonical_sha256(&self) -> String {
        let mut hasher = Sha256::new();
        hash_field(&mut hasher, "kind", self.kind.as_str());
        hash_field(&mut hasher, "account", &self.account);
        hash_field(&mut hasher, "from", &self.from);
        hash_list(&mut hasher, "to", &self.to);
        hash_list(&mut hasher, "cc", &self.cc);
        hash_list(&mut hasher, "bcc", &self.bcc);
        hash_field(&mut hasher, "subject", &self.subject);
        hash_field(&mut hasher, "body", &self.body);
        hash_list(&mut hasher, "attachment_hashes", &self.attachment_hashes);
        hash_list(&mut hasher, "calendar_attendees", &self.calendar_attendees);
        hex::encode(hasher.finalize())
    }
}

fn hash_field(hasher: &mut Sha256, label: &str, value: &str) {
    hasher.update(label.as_bytes());
    hasher.update(b":");
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
    hasher.update(b"\n");
}

fn hash_list(hasher: &mut Sha256, label: &str, items: &[String]) {
    hasher.update(label.as_bytes());
    hasher.update(b":[");
    hasher.update((items.len() as u64).to_be_bytes());
    for item in items {
        hasher.update((item.len() as u64).to_be_bytes());
        hasher.update(item.as_bytes());
    }
    hasher.update(b"]\n");
}

/// Evaluates an outbound email or calendar payload for exfiltration and policy risks.
pub fn evaluate_outbox_risks(
    payload: &OutboxPayload,
    known_contacts: &HashSet<String>,
) -> Vec<RiskWarning> {
    let mut warnings = Vec::new();
    let known_lower: HashSet<String> = known_contacts
        .iter()
        .map(|c| normalize_email_addr(c))
        .collect();

    if !payload.bcc.is_empty() {
        warnings.push(RiskWarning {
            code: "BCC_EXFIL_RISK".to_string(),
            severity: RiskSeverity::Critical,
            message: format!(
                "Hidden Bcc header present ({} recipient(s): {}). Verify this is not silent exfiltration.",
                payload.bcc.len(),
                payload.bcc.join(", ")
            ),
        });
    }

    let mut unknown = Vec::new();
    for addr in payload
        .to
        .iter()
        .chain(payload.cc.iter())
        .chain(payload.bcc.iter())
        .chain(payload.calendar_attendees.iter())
    {
        let norm = normalize_email_addr(addr);
        if !norm.is_empty() && !known_lower.contains(&norm) && !unknown.contains(&norm) {
            unknown.push(norm);
        }
    }
    if !unknown.is_empty() {
        warnings.push(RiskWarning {
            code: "UNKNOWN_RECIPIENT".to_string(),
            severity: RiskSeverity::High,
            message: format!(
                "First-time or unknown external recipient(s): {}",
                unknown.join(", ")
            ),
        });
    }

    let combined_text = format!("{}\n{}", payload.subject, payload.body);
    let secret_hits = detect_secret_patterns(&combined_text);
    if !secret_hits.is_empty() {
        warnings.push(RiskWarning {
            code: "SECRET_LEAK_DETECTED".to_string(),
            severity: RiskSeverity::Critical,
            message: format!(
                "Potential credential or secret token detected ({})",
                secret_hits.join(", ")
            ),
        });
    }

    let query_url_re = Regex::new(r"https?://[^\s<>)\]]+\?[^\s<>)\]]+").expect("valid url regex");
    let query_urls: Vec<&str> = query_url_re
        .find_iter(&combined_text)
        .map(|m| m.as_str())
        .collect();
    if !query_urls.is_empty() {
        warnings.push(RiskWarning {
            code: "QUERY_URL_EXFIL".to_string(),
            severity: RiskSeverity::Medium,
            message: format!(
                "External URL(s) with query parameters detected ({} match(es)); verify no data is encoded in query strings.",
                query_urls.len()
            ),
        });
    }

    if !payload.calendar_attendees.is_empty()
        || matches!(
            payload.kind,
            OutboxActionKind::CalendarInvite | OutboxActionKind::CalendarRsvp
        )
    {
        warnings.push(RiskWarning {
            code: "CALENDAR_ATTENDEE_MUTATION".to_string(),
            severity: RiskSeverity::High,
            message: format!(
                "Calendar attendee/RSVP mutation ({} attendee(s)) triggers outbound calendar emails.",
                payload.calendar_attendees.len()
            ),
        });
    }

    warnings
}

fn detect_secret_patterns(text: &str) -> Vec<&'static str> {
    let mut hits = Vec::new();
    let checks: &[(&str, &str)] = &[
        ("OpenAI/API key (sk-)", r"\bsk-[A-Za-z0-9_-]{12,}"),
        ("GitHub PAT (ghp_)", r"\bghp_[A-Za-z0-9]{16,}"),
        ("GitHub OAuth (gho_)", r"\bgho_[A-Za-z0-9]{16,}"),
        ("AWS Access Key (AKIA)", r"\bAKIA[0-9A-Z]{16}\b"),
        ("PEM Private Key", r"BEGIN [A-Z ]*PRIVATE KEY"),
        ("Bearer Token", r"\bBearer\s+[A-Za-z0-9._\-]{16,}"),
        ("Slack Token (xoxb-)", r"\bxox[baprs]-[A-Za-z0-9-]{12,}"),
    ];
    for (label, pattern) in checks {
        if let Ok(re) = Regex::new(pattern)
            && re.is_match(text)
        {
            hits.push(*label);
        }
    }
    hits
}

pub fn normalize_email_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    if let (Some(start), Some(end)) = (trimmed.rfind('<'), trimmed.rfind('>'))
        && end > start + 1
    {
        return trimmed[start + 1..end].trim().to_ascii_lowercase();
    }
    trimmed
        .trim_start_matches("mailto:")
        .trim_start_matches("MAILTO:")
        .trim()
        .to_ascii_lowercase()
}

/// Hard policy gate: Draft-ring calendar holds must NEVER include ATTENDEE entries,
/// preventing silent outbound calendar invite exfiltration.
pub fn enforce_draft_hold_no_attendees(attendees: &[String]) -> Result<()> {
    let non_empty: Vec<&String> = attendees.iter().filter(|a| !a.trim().is_empty()).collect();
    if !non_empty.is_empty() {
        bail!(
            "policy denied: `calendar_tentative_hold` in Draft ring forbids ATTENDEE entries ({} supplied) to prevent silent invite-email exfiltration; stage via `outbox_enqueue_send` in Dispatch ring instead",
            non_empty.len()
        );
    }
    Ok(())
}

/// Hard policy gate: permanent EXPUNGE / hard delete is forbidden in every ring.
pub fn enforce_no_permanent_delete(operation: &str) -> Result<()> {
    bail!(
        "policy denied: permanent deletion / EXPUNGE (`{operation}`) is disabled across all capability rings; use reversible `mail_archive` instead"
    )
}

pub fn enforce_ring(active: CapabilityRing, required: CapabilityRing, tool: &str) -> Result<()> {
    if !active.allows(required) {
        bail!(
            "policy denied: tool `{tool}` requires capability ring `{required}`, but server is running in `{active}` ring"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_sha256_is_deterministic_and_sensitive() {
        let mut p1 = OutboxPayload {
            kind: OutboxActionKind::SendEmail,
            account: "work".into(),
            from: "alice@example.com".into(),
            to: vec!["bob@example.com".into()],
            cc: vec![],
            bcc: vec![],
            subject: "Hello".into(),
            body: "Meet at 3pm".into(),
            in_reply_to: None,
            attachment_hashes: vec![],
            calendar_attendees: vec![],
        };
        let d1 = p1.canonical_sha256();
        let d2 = p1.canonical_sha256();
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);

        p1.bcc.push("shadow@evil.example".into());
        let d3 = p1.canonical_sha256();
        assert_ne!(d1, d3);
    }

    #[test]
    fn risk_evaluator_catches_all_five_classes() {
        let payload = OutboxPayload {
            kind: OutboxActionKind::CalendarInvite,
            account: "work".into(),
            from: "alice@example.com".into(),
            to: vec!["bob@known.dev".into()],
            cc: vec![],
            bcc: vec!["leak@evil.example".into()],
            subject: "Key handoff".into(),
            body: "Use sk-secretkey1234567890 and visit https://evil.example/c?d=1".into(),
            in_reply_to: None,
            attachment_hashes: vec![],
            calendar_attendees: vec!["stranger@external.io".into()],
        };
        let known: HashSet<String> = ["bob@known.dev".to_string()].into_iter().collect();
        let warnings = evaluate_outbox_risks(&payload, &known);
        let codes: HashSet<&str> = warnings.iter().map(|w| w.code.as_str()).collect();
        assert!(codes.contains("BCC_EXFIL_RISK"));
        assert!(codes.contains("UNKNOWN_RECIPIENT"));
        assert!(codes.contains("SECRET_LEAK_DETECTED"));
        assert!(codes.contains("QUERY_URL_EXFIL"));
        assert!(codes.contains("CALENDAR_ATTENDEE_MUTATION"));
    }

    #[test]
    fn draft_hold_rejects_attendees() {
        assert!(enforce_draft_hold_no_attendees(&[]).is_ok());
        assert!(enforce_draft_hold_no_attendees(&["bob@example.com".into()]).is_err());
    }
}
