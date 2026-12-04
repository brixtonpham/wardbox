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

pub const TRUSTED_AUTO_APPROVE_ACTOR: &str = "policy:trusted-allowlist";
pub const TRUSTED_AUTO_APPROVE_POLICY: &str = "trusted_allowlist";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum TrustedAutoApproveDecision {
    Approved {
        policy: String,
        approved_by: String,
        matched_recipients: Vec<String>,
    },
    Denied {
        reasons: Vec<String>,
        blocking_codes: Vec<String>,
    },
}

impl TrustedAutoApproveDecision {
    pub fn is_approved(&self) -> bool {
        matches!(self, Self::Approved { .. })
    }
}

/// Evaluates an outbound email or calendar payload for exfiltration and policy risks.
pub fn evaluate_outbox_risks(
    payload: &OutboxPayload,
    known_contacts: &HashSet<String>,
) -> Vec<RiskWarning> {
    evaluate_outbox_risks_with_trusted(payload, known_contacts, &[])
}

/// Evaluates an outbound email or calendar payload for exfiltration and policy risks,
/// treating `To`/`Cc` recipients matching `trusted_recipients` as known contacts while
/// keeping all `Bcc`, secret-leak, query-URL, and calendar-attendee checks unconditional.
pub fn evaluate_outbox_risks_with_trusted(
    payload: &OutboxPayload,
    known_contacts: &HashSet<String>,
    trusted_recipients: &[String],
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
    for addr in payload.to.iter().chain(payload.cc.iter()) {
        let norm = normalize_email_addr(addr);
        let is_known = known_lower.contains(&norm)
            || recipient_matches_trusted_allowlist(addr, trusted_recipients);
        if !norm.is_empty() && !is_known && !unknown.contains(&norm) {
            unknown.push(norm);
        }
    }
    for addr in payload.bcc.iter().chain(payload.calendar_attendees.iter()) {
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

    let combined_text = collect_outbox_scan_text(payload);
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

    let query_urls = detect_query_urls(&combined_text);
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

fn collect_outbox_scan_text(payload: &OutboxPayload) -> String {
    let mut parts = Vec::with_capacity(
        4 + payload.to.len()
            + payload.cc.len()
            + payload.bcc.len()
            + payload.calendar_attendees.len(),
    );
    if !payload.from.is_empty() {
        parts.push(payload.from.as_str());
    }
    for addr in payload
        .to
        .iter()
        .chain(payload.cc.iter())
        .chain(payload.bcc.iter())
        .chain(payload.calendar_attendees.iter())
    {
        if !addr.is_empty() {
            parts.push(addr.as_str());
        }
    }
    if let Some(in_reply_to) = payload.in_reply_to.as_deref()
        && !in_reply_to.is_empty()
    {
        parts.push(in_reply_to);
    }
    parts.push(payload.subject.as_str());
    parts.push(payload.body.as_str());
    parts.join("\n")
}

fn detect_query_urls(text: &str) -> Vec<&str> {
    let query_url_re = Regex::new(r"https?://[^\s<>)\]]+\?[^\s<>)\]]+").expect("valid url regex");
    query_url_re.find_iter(text).map(|m| m.as_str()).collect()
}

fn is_valid_domain_hostname(domain: &str) -> bool {
    if domain.is_empty()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return false;
    }
    if !domain
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return false;
    }
    domain
        .split('.')
        .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'))
}

fn is_valid_local_part(local: &str) -> bool {
    !local.is_empty()
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
                    b,
                    b',' | b';'
                        | b'<'
                        | b'>'
                        | b'"'
                        | b'\''
                        | b'*'
                        | b'@'
                        | b'\\'
                        | b':'
                        | b'('
                        | b')'
                        | b'['
                        | b']'
                )
        })
}

/// Validates and canonicalizes a `trusted_recipients` allowlist entry.
///
/// Accepts ONLY:
/// - Exact email addresses (`local@domain.tld`)
/// - Exact anchored domain rules (`@domain.tld`)
///
/// Rejects empty values, wildcards (`*`), bare `@`, commas/semicolons, angle brackets,
/// quotes, whitespace, and control characters.
pub fn validate_trusted_recipient_entry(entry: &str) -> Result<String> {
    if entry.chars().any(char::is_control) {
        bail!("invalid trusted_recipients entry: control characters are forbidden");
    }
    let norm = entry.trim().to_ascii_lowercase();
    if norm.is_empty() {
        bail!("invalid trusted_recipients entry: must not be empty");
    }
    if norm.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, ',' | ';' | '<' | '>' | '"' | '\'' | '*')
    }) {
        bail!(
            "invalid trusted_recipients entry `{entry}`: whitespace, wildcards, quotes, brackets, and list separators are forbidden"
        );
    }
    if let Some(domain) = norm.strip_prefix('@') {
        if domain.contains('@') || !is_valid_domain_hostname(domain) {
            bail!(
                "invalid trusted_recipients domain `{entry}`: expected `@domain.tld` with valid hostname labels"
            );
        }
        return Ok(norm);
    }
    let mut parts = norm.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    if parts.next().is_some() || !is_valid_local_part(local) || !is_valid_domain_hostname(domain) {
        bail!(
            "invalid trusted_recipients entry `{entry}`: expected exact `local@domain.tld` or `@domain.tld`"
        );
    }
    Ok(norm)
}

fn parse_strict_single_mailbox(raw: &str) -> Option<(String, String)> {
    if raw.chars().any(char::is_control) || raw.contains([',', ';']) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let open_count = trimmed.matches('<').count();
    let close_count = trimmed.matches('>').count();
    if open_count > 1 || close_count > 1 || open_count != close_count {
        return None;
    }
    let addr_spec = if open_count == 1 {
        let start = trimmed.find('<')?;
        let end = trimmed.find('>')?;
        if end <= start + 1 || end + 1 != trimmed.len() {
            return None;
        }
        trimmed[start + 1..end].trim()
    } else {
        trimmed
    };
    if addr_spec.starts_with('@') {
        return None;
    }
    let validated = validate_trusted_recipient_entry(addr_spec).ok()?;
    let domain = validated.split_once('@')?.1.to_string();
    Some((validated, domain))
}

/// Checks whether a single recipient address strictly matches `trusted_recipients`.
///
/// Exact domain rules (`@company.com`) match only when the recipient's domain equals
/// `company.com` exactly — blocking suffix spoofing (`evil-company.com`), prefix spoofing
/// (`company.com.evil.io`), subdomains (`sub.company.com`), and header/list injection.
pub fn recipient_matches_trusted_allowlist(addr: &str, trusted_recipients: &[String]) -> bool {
    let Some((full_lower, domain_lower)) = parse_strict_single_mailbox(addr) else {
        return false;
    };
    for rule in trusted_recipients {
        let Ok(norm_rule) = validate_trusted_recipient_entry(rule) else {
            continue;
        };
        if let Some(rule_domain) = norm_rule.strip_prefix('@') {
            if domain_lower == rule_domain {
                return true;
            }
        } else if full_lower == norm_rule {
            return true;
        }
    }
    false
}

/// Fail-closed policy gate for explicit opt-in `--auto-approve-trusted`.
///
/// Hard non-bypassable blocks:
/// - Empty or invalid `trusted_recipients` allowlist
/// - Any non-empty `Bcc` header (even if every `Bcc` address is in `trusted_recipients`)
/// - Empty `To` list
/// - Any risk warning (including `SECRET_LEAK_DETECTED`, `BCC_EXFIL_RISK`, `QUERY_URL_EXFIL`,
///   `UNKNOWN_RECIPIENT`, `CALENDAR_ATTENDEE_MUTATION`)
/// - Defense-in-depth payload scan for secrets, query-param URLs, and calendar attendee mutations
/// - Any malformed or non-allowlisted recipient in `To` or `Cc`
pub fn evaluate_trusted_auto_approve(
    payload: &OutboxPayload,
    warnings: &[RiskWarning],
    trusted_recipients: &[String],
) -> TrustedAutoApproveDecision {
    let mut blocking_codes = Vec::new();
    let mut reasons = Vec::new();

    let mut push_block = |code: &str, reason: String| {
        if !blocking_codes.iter().any(|c: &String| c == code) {
            blocking_codes.push(code.to_string());
        }
        if !reasons.iter().any(|r: &String| r == &reason) {
            reasons.push(reason);
        }
    };

    let valid_rules: Vec<String> = trusted_recipients
        .iter()
        .filter_map(|r| validate_trusted_recipient_entry(r).ok())
        .collect();
    if valid_rules.is_empty() {
        push_block(
            "EMPTY_TRUSTED_ALLOWLIST",
            "trusted_recipients allowlist is empty; failing closed to manual human approval"
                .to_string(),
        );
    }

    if !payload.bcc.is_empty() {
        push_block(
            "BCC_EXFIL_RISK",
            format!(
                "non-empty Bcc header ({} recipient(s)) is unconditionally blocked from auto-approval",
                payload.bcc.len()
            ),
        );
    }

    if payload.to.is_empty() {
        push_block(
            "NO_RECIPIENTS",
            "outbound payload has no To recipients".to_string(),
        );
    }

    for w in warnings {
        push_block(&w.code, w.message.clone());
    }

    // Defense-in-depth payload scans (cannot be bypassed even if caller passes empty warnings).
    let combined_text = collect_outbox_scan_text(payload);
    let secret_hits = detect_secret_patterns(&combined_text);
    if !secret_hits.is_empty() {
        push_block(
            "SECRET_LEAK_DETECTED",
            format!(
                "Potential credential or secret token detected ({})",
                secret_hits.join(", ")
            ),
        );
    }
    let query_urls = detect_query_urls(&combined_text);
    if !query_urls.is_empty() {
        push_block(
            "QUERY_URL_EXFIL",
            format!(
                "External URL(s) with query parameters detected ({} match(es)); verify no data is encoded in query strings.",
                query_urls.len()
            ),
        );
    }
    if !payload.calendar_attendees.is_empty()
        || matches!(
            payload.kind,
            OutboxActionKind::CalendarInvite | OutboxActionKind::CalendarRsvp
        )
    {
        push_block(
            "CALENDAR_ATTENDEE_MUTATION",
            format!(
                "Calendar attendee/RSVP mutation ({} attendee(s)) requires manual human approval.",
                payload.calendar_attendees.len()
            ),
        );
    }

    let mut matched_recipients = Vec::new();
    for addr in payload.to.iter().chain(payload.cc.iter()) {
        if let Some((full_lower, _)) = parse_strict_single_mailbox(addr)
            && recipient_matches_trusted_allowlist(addr, &valid_rules)
        {
            if !matched_recipients.contains(&full_lower) {
                matched_recipients.push(full_lower);
            }
        } else {
            push_block(
                "UNTRUSTED_RECIPIENT",
                format!("recipient `{addr}` is not in trusted_recipients allowlist"),
            );
        }
    }

    if blocking_codes.is_empty() {
        TrustedAutoApproveDecision::Approved {
            policy: TRUSTED_AUTO_APPROVE_POLICY.to_string(),
            approved_by: TRUSTED_AUTO_APPROVE_ACTOR.to_string(),
            matched_recipients,
        }
    } else {
        TrustedAutoApproveDecision::Denied {
            reasons,
            blocking_codes,
        }
    }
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

    fn clean_payload(to: Vec<&str>, cc: Vec<&str>, bcc: Vec<&str>) -> OutboxPayload {
        OutboxPayload {
            kind: OutboxActionKind::SendEmail,
            account: "work".into(),
            from: "alice@company.com".into(),
            to: to.into_iter().map(String::from).collect(),
            cc: cc.into_iter().map(String::from).collect(),
            bcc: bcc.into_iter().map(String::from).collect(),
            subject: "Weekly status".into(),
            body: "All checks green for today.".into(),
            in_reply_to: None,
            attachment_hashes: vec![],
            calendar_attendees: vec![],
        }
    }

    #[test]
    fn trusted_recipient_validation_rejects_wildcards_bare_at_and_injection() {
        assert_eq!(
            validate_trusted_recipient_entry("bob@partner.dev").unwrap(),
            "bob@partner.dev"
        );
        assert_eq!(
            validate_trusted_recipient_entry("  Bob@Partner.DEV  ").unwrap(),
            "bob@partner.dev"
        );
        assert_eq!(
            validate_trusted_recipient_entry("@company.com").unwrap(),
            "@company.com"
        );
        assert_eq!(
            validate_trusted_recipient_entry("@Sub.Company.COM").unwrap(),
            "@sub.company.com"
        );

        for bad in [
            "",
            "   ",
            "@",
            "@.",
            "@com",
            "@.company.com",
            "@company.com.",
            "@company..com",
            "*@company.com",
            "bob@*.company.com",
            "bob@partner.dev, evil@x.io",
            "bob@partner.dev; evil@x.io",
            "bob@partner.dev\r\nBcc: x@y.com",
            "<bob@partner.dev>",
            "\"bob\"@partner.dev",
            "bob@partner@dev.com",
            "not-an-email",
        ] {
            assert!(
                validate_trusted_recipient_entry(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn trusted_auto_approve_allows_clean_exact_and_domain_recipients() {
        let trusted = vec!["bob@partner.dev".to_string(), "@company.com".to_string()];
        let payload = clean_payload(
            vec!["Bob <Bob@Partner.DEV>"],
            vec!["alice@company.com"],
            vec![],
        );
        let warnings = evaluate_outbox_risks_with_trusted(&payload, &HashSet::new(), &trusted);
        assert!(warnings.is_empty(), "expected zero warnings: {warnings:?}");

        let decision = evaluate_trusted_auto_approve(&payload, &warnings, &trusted);
        assert!(decision.is_approved());
        match decision {
            TrustedAutoApproveDecision::Approved {
                policy,
                approved_by,
                matched_recipients,
            } => {
                assert_eq!(policy, TRUSTED_AUTO_APPROVE_POLICY);
                assert_eq!(approved_by, TRUSTED_AUTO_APPROVE_ACTOR);
                assert_eq!(
                    matched_recipients,
                    vec![
                        "bob@partner.dev".to_string(),
                        "alice@company.com".to_string()
                    ]
                );
            }
            other => panic!("expected Approved, got {other:?}"),
        }
    }

    #[test]
    fn trusted_auto_approve_hard_blocks_empty_allowlist() {
        let payload = clean_payload(vec!["bob@partner.dev"], vec![], vec![]);
        let decision = evaluate_trusted_auto_approve(&payload, &[], &[]);
        assert!(!decision.is_approved());
        match decision {
            TrustedAutoApproveDecision::Denied { blocking_codes, .. } => {
                assert!(blocking_codes.contains(&"EMPTY_TRUSTED_ALLOWLIST".to_string()));
            }
            other => panic!("expected Denied, got {other:?}"),
        }
    }

    #[test]
    fn trusted_auto_approve_hard_blocks_bcc_even_if_bcc_is_trusted() {
        let trusted = vec!["bob@partner.dev".to_string()];
        let payload = clean_payload(vec!["bob@partner.dev"], vec![], vec!["bob@partner.dev"]);
        let warnings = evaluate_outbox_risks_with_trusted(&payload, &HashSet::new(), &trusted);
        assert!(warnings.iter().any(|w| w.code == "BCC_EXFIL_RISK"));

        // Blocked with warnings populated
        let decision = evaluate_trusted_auto_approve(&payload, &warnings, &trusted);
        assert!(!decision.is_approved());
        match decision {
            TrustedAutoApproveDecision::Denied { blocking_codes, .. } => {
                assert!(blocking_codes.contains(&"BCC_EXFIL_RISK".to_string()));
            }
            other => panic!("expected Denied, got {other:?}"),
        }

        // Defense-in-depth: still blocked even if caller passes empty warnings
        let decision_empty_warn = evaluate_trusted_auto_approve(&payload, &[], &trusted);
        assert!(!decision_empty_warn.is_approved());
        match decision_empty_warn {
            TrustedAutoApproveDecision::Denied { blocking_codes, .. } => {
                assert!(blocking_codes.contains(&"BCC_EXFIL_RISK".to_string()));
            }
            other => panic!("expected Denied, got {other:?}"),
        }
    }

    #[test]
    fn trusted_auto_approve_hard_blocks_secret_leak_and_query_url() {
        let trusted = vec!["bob@partner.dev".to_string()];

        let mut secret_payload = clean_payload(vec!["bob@partner.dev"], vec![], vec![]);
        secret_payload.body = format!(
            "Here is the token: {}",
            concat!("ghp_", "1234567890", "abcdef1234")
        );
        let secret_warnings =
            evaluate_outbox_risks_with_trusted(&secret_payload, &HashSet::new(), &trusted);
        assert!(
            secret_warnings
                .iter()
                .any(|w| w.code == "SECRET_LEAK_DETECTED")
        );
        for w in [secret_warnings.as_slice(), &[]] {
            let d = evaluate_trusted_auto_approve(&secret_payload, w, &trusted);
            match d {
                TrustedAutoApproveDecision::Denied { blocking_codes, .. } => {
                    assert!(blocking_codes.contains(&"SECRET_LEAK_DETECTED".to_string()));
                }
                other => panic!("expected Denied for secret leak, got {other:?}"),
            }
        }

        let mut url_payload = clean_payload(vec!["bob@partner.dev"], vec![], vec![]);
        url_payload.body = "See https://company.com/track?leak=1".into();
        let url_warnings =
            evaluate_outbox_risks_with_trusted(&url_payload, &HashSet::new(), &trusted);
        assert!(url_warnings.iter().any(|w| w.code == "QUERY_URL_EXFIL"));
        for w in [url_warnings.as_slice(), &[]] {
            let d = evaluate_trusted_auto_approve(&url_payload, w, &trusted);
            match d {
                TrustedAutoApproveDecision::Denied { blocking_codes, .. } => {
                    assert!(blocking_codes.contains(&"QUERY_URL_EXFIL".to_string()));
                }
                other => panic!("expected Denied for query URL, got {other:?}"),
            }
        }
    }

    #[test]
    fn trusted_auto_approve_hard_blocks_partial_untrusted_to_or_cc() {
        let trusted = vec!["bob@partner.dev".to_string()];

        let mixed_to = clean_payload(
            vec!["bob@partner.dev", "stranger@external.io"],
            vec![],
            vec![],
        );
        let d_to = evaluate_trusted_auto_approve(&mixed_to, &[], &trusted);
        match d_to {
            TrustedAutoApproveDecision::Denied { blocking_codes, .. } => {
                assert!(blocking_codes.contains(&"UNTRUSTED_RECIPIENT".to_string()));
            }
            other => panic!("expected Denied for mixed To, got {other:?}"),
        }

        let mixed_cc = clean_payload(
            vec!["bob@partner.dev"],
            vec!["stranger@external.io"],
            vec![],
        );
        let d_cc = evaluate_trusted_auto_approve(&mixed_cc, &[], &trusted);
        match d_cc {
            TrustedAutoApproveDecision::Denied { blocking_codes, .. } => {
                assert!(blocking_codes.contains(&"UNTRUSTED_RECIPIENT".to_string()));
            }
            other => panic!("expected Denied for mixed Cc, got {other:?}"),
        }
    }

    #[test]
    fn trusted_auto_approve_blocks_domain_spoofing_and_header_injection() {
        let trusted = vec!["@company.com".to_string(), "bob@partner.dev".to_string()];

        for spoofed in [
            "evil@notcompany.com",
            "evil@evil-company.com",
            "evil@company.com.evil.io",
            "evil@sub.company.com",
            "bob@partner.dev, evil@attacker.io",
            "bob@partner.dev; evil@attacker.io",
            "bob@partner.dev\r\nBcc: evil@attacker.io",
            "Bob <bob@partner.dev> <evil@attacker.io>",
            "Bob <bob@partner.dev> trailing",
        ] {
            assert!(
                !recipient_matches_trusted_allowlist(spoofed, &trusted),
                "spoofed recipient `{spoofed}` must NEVER match trusted allowlist"
            );
            let p = clean_payload(vec![spoofed], vec![], vec![]);
            let d = evaluate_trusted_auto_approve(&p, &[], &trusted);
            assert!(
                !d.is_approved(),
                "spoofed recipient `{spoofed}` must NEVER be auto-approved"
            );
        }
    }

    #[test]
    fn trusted_auto_approve_blocks_calendar_invite_and_rsvp() {
        let trusted = vec!["bob@partner.dev".to_string()];

        let mut invite = clean_payload(vec!["bob@partner.dev"], vec![], vec![]);
        invite.kind = OutboxActionKind::CalendarInvite;
        invite.calendar_attendees = vec!["bob@partner.dev".into()];
        let d_inv = evaluate_trusted_auto_approve(&invite, &[], &trusted);
        match d_inv {
            TrustedAutoApproveDecision::Denied { blocking_codes, .. } => {
                assert!(blocking_codes.contains(&"CALENDAR_ATTENDEE_MUTATION".to_string()));
            }
            other => panic!("expected Denied for CalendarInvite, got {other:?}"),
        }

        let mut rsvp = clean_payload(vec!["bob@partner.dev"], vec![], vec![]);
        rsvp.kind = OutboxActionKind::CalendarRsvp;
        let d_rsvp = evaluate_trusted_auto_approve(&rsvp, &[], &trusted);
        match d_rsvp {
            TrustedAutoApproveDecision::Denied { blocking_codes, .. } => {
                assert!(blocking_codes.contains(&"CALENDAR_ATTENDEE_MUTATION".to_string()));
            }
            other => panic!("expected Denied for CalendarRsvp, got {other:?}"),
        }
    }

    #[test]
    fn blocks_secret_and_query_url_exfil_in_headers_and_special_local_parts() {
        let trusted = vec!["bob@partner.dev".to_string(), "@company.com".to_string()];

        // Secret hidden in To display name
        let secret_to = clean_payload(
            vec!["ghp_1234567890abcdef1234 <bob@partner.dev>"],
            vec![],
            vec![],
        );
        let w = evaluate_outbox_risks_with_trusted(&secret_to, &HashSet::new(), &trusted);
        assert!(w.iter().any(|x| x.code == "SECRET_LEAK_DETECTED"));
        let d = evaluate_trusted_auto_approve(&secret_to, &[], &trusted);
        match d {
            TrustedAutoApproveDecision::Denied { blocking_codes, .. } => {
                assert!(blocking_codes.contains(&"SECRET_LEAK_DETECTED".to_string()));
            }
            other => panic!("expected Denied for secret in To display name, got {other:?}"),
        }

        // Query URL hidden in To display name
        let url_to = clean_payload(
            vec!["https://evil.example/x?k=1 <bob@partner.dev>"],
            vec![],
            vec![],
        );
        let w_url = evaluate_outbox_risks_with_trusted(&url_to, &HashSet::new(), &trusted);
        assert!(w_url.iter().any(|x| x.code == "QUERY_URL_EXFIL"));
        let d_url = evaluate_trusted_auto_approve(&url_to, &[], &trusted);
        match d_url {
            TrustedAutoApproveDecision::Denied { blocking_codes, .. } => {
                assert!(blocking_codes.contains(&"QUERY_URL_EXFIL".to_string()));
            }
            other => panic!("expected Denied for query URL in To display name, got {other:?}"),
        }

        // Secret hidden in From, Cc, and In-Reply-To
        let mut secret_from = clean_payload(vec!["bob@partner.dev"], vec![], vec![]);
        secret_from.from = format!(
            "{} <me@company.com>",
            concat!("ghp_", "1234567890", "abcdef1234")
        );
        assert!(!evaluate_trusted_auto_approve(&secret_from, &[], &trusted).is_approved());

        let fake_cc_tok = format!(
            "{} <alice@company.com>",
            concat!("ghp_", "1234567890", "abcdef1234")
        );
        let secret_cc = clean_payload(vec!["bob@partner.dev"], vec![fake_cc_tok.as_str()], vec![]);
        assert!(!evaluate_trusted_auto_approve(&secret_cc, &[], &trusted).is_approved());

        let mut url_reply = clean_payload(vec!["bob@partner.dev"], vec![], vec![]);
        url_reply.in_reply_to = Some("<https://evil.example/exfil?tok=abc@mail.example>".into());
        assert!(!evaluate_trusted_auto_approve(&url_reply, &[], &trusted).is_approved());

        // Control chars and RFC 5322 special chars in local part must never match allowlist
        for bad_addr in [
            "Bob\x07 <bob@partner.dev>",
            "Bob\t<bob@partner.dev>",
            "Bob\x1b[31m <bob@partner.dev>",
            "mailto:bob@company.com",
            "group:bob@company.com",
            "bob(comment)@company.com",
            "bob[1]@company.com",
        ] {
            assert!(
                !recipient_matches_trusted_allowlist(bad_addr, &trusted),
                "expected `{bad_addr}` to be rejected"
            );
            let p = clean_payload(vec![bad_addr], vec![], vec![]);
            assert!(!evaluate_trusted_auto_approve(&p, &[], &trusted).is_approved());
        }
    }
}
