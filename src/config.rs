#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::policy::CapabilityRing;

pub const DEFAULT_GOOGLE_OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const DEFAULT_MICROSOFT_TENANT: &str = "common";
pub const DEFAULT_MICROSOFT_GRAPH_CALENDAR_VIEW_URL: &str =
    "https://graph.microsoft.com/v1.0/me/calendarView";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProviderQuirks {
    pub requires_imap_id: bool,
    pub disable_sasl_ir: bool,
    pub caldav_read_only: bool,
    pub caldav_warning: Option<&'static str>,
    pub preserve_caldav_primary_path: bool,
    pub mutf7_folders: bool,
    pub daily_mb_cap_recommended: u64,
    pub auth_method: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProviderPreset {
    pub id: &'static str,
    pub display_name: &'static str,
    pub domains: &'static [&'static str],
    pub imap_host: Option<&'static str>,
    pub imap_port: Option<u16>,
    pub smtp_host: Option<&'static str>,
    pub smtp_port: Option<u16>,
    pub jmap_url: Option<&'static str>,
    pub caldav_url: Option<&'static str>,
    pub quirks: ProviderQuirks,
    pub notes: &'static str,
}

pub const PROVIDER_PRESETS: &[ProviderPreset] = &[
    ProviderPreset {
        id: "gmail",
        display_name: "Gmail / Google Workspace",
        domains: &["gmail.com", "googlemail.com"],
        imap_host: Some("imap.gmail.com"),
        imap_port: Some(993),
        smtp_host: Some("smtp.gmail.com"),
        smtp_port: Some(465),
        jmap_url: None,
        caldav_url: Some("https://apidata.googleusercontent.com/caldav/v2/"),
        quirks: ProviderQuirks {
            requires_imap_id: false,
            disable_sasl_ir: false,
            caldav_read_only: false,
            caldav_warning: None,
            preserve_caldav_primary_path: false,
            mutf7_folders: false,
            daily_mb_cap_recommended: 1024,
            auth_method: "byo-gcp-oauth2",
        },
        notes: "Use BYO GCP OAuth2 (run `wardbox auth google --setup`) with Consent Screen set to In Production. Keep daily IMAP sync <= 1024 MB to stay far below Gmail's 2.5 GB/day lockout threshold.",
    },
    ProviderPreset {
        id: "fastmail",
        display_name: "Fastmail (JMAP + CalDAV)",
        domains: &["fastmail.com", "fastmail.fm", "messagingengine.com"],
        imap_host: Some("imap.fastmail.com"),
        imap_port: Some(993),
        smtp_host: Some("smtp.fastmail.com"),
        smtp_port: Some(465),
        jmap_url: Some("https://api.fastmail.com/jmap/session"),
        caldav_url: Some("https://caldav.fastmail.com/dav/calendars/user/"),
        quirks: ProviderQuirks {
            requires_imap_id: false,
            disable_sasl_ir: false,
            caldav_read_only: false,
            caldav_warning: None,
            preserve_caldav_primary_path: false,
            mutf7_folders: false,
            daily_mb_cap_recommended: 2048,
            auth_method: "api-token",
        },
        notes: "Preferred JMAP provider. Create a scoped Fastmail API token and store it in an env var or OS keychain.",
    },
    ProviderPreset {
        id: "icloud",
        display_name: "Apple iCloud Mail & Calendar",
        domains: &["icloud.com", "me.com", "mac.com"],
        imap_host: Some("imap.mail.me.com"),
        imap_port: Some(993),
        smtp_host: Some("smtp.mail.me.com"),
        smtp_port: Some(587),
        jmap_url: None,
        caldav_url: Some("https://caldav.icloud.com/"),
        quirks: ProviderQuirks {
            requires_imap_id: false,
            disable_sasl_ir: false,
            caldav_read_only: false,
            caldav_warning: None,
            preserve_caldav_primary_path: false,
            mutf7_folders: false,
            daily_mb_cap_recommended: 512,
            auth_method: "app-password",
        },
        notes: "Requires an Apple app-specific password. Use conservative sync intervals to avoid iCloud CalDAV 503 throttling.",
    },
    ProviderPreset {
        id: "outlook",
        display_name: "Outlook / Microsoft 365",
        domains: &["outlook.com", "hotmail.com", "live.com", "office365.com"],
        imap_host: Some("outlook.office365.com"),
        imap_port: Some(993),
        smtp_host: Some("smtp.office365.com"),
        smtp_port: Some(587),
        jmap_url: None,
        caldav_url: None,
        quirks: ProviderQuirks {
            requires_imap_id: false,
            disable_sasl_ir: false,
            caldav_read_only: false,
            caldav_warning: None,
            preserve_caldav_primary_path: false,
            mutf7_folders: false,
            daily_mb_cap_recommended: 1024,
            auth_method: "oauth2",
        },
        notes: "Uses BYO Microsoft Entra ID OAuth2 (`wardbox auth microsoft --setup`) for Microsoft Graph Calendar & IMAP/SMTP XOAUTH2. Windows TZIDs in incoming .ics invites and Graph events are automatically normalized via CLDR.",
    },
    ProviderPreset {
        id: "proton-bridge",
        display_name: "Proton Mail Bridge (Local Loopback)",
        domains: &["proton.me", "protonmail.com", "pm.me"],
        imap_host: Some("127.0.0.1"),
        imap_port: Some(1143),
        smtp_host: Some("127.0.0.1"),
        smtp_port: Some(1025),
        jmap_url: None,
        caldav_url: None,
        quirks: ProviderQuirks {
            requires_imap_id: false,
            disable_sasl_ir: false,
            caldav_read_only: false,
            caldav_warning: None,
            preserve_caldav_primary_path: false,
            mutf7_folders: false,
            daily_mb_cap_recommended: 2048,
            auth_method: "local-bridge",
        },
        notes: "Connects over loopback to locally running Proton Mail Bridge; never routed through external proxies.",
    },
    ProviderPreset {
        id: "stalwart",
        display_name: "Stalwart Mail Server (Self-Hosted JMAP/CalDAV)",
        domains: &["stalwart.local"],
        imap_host: Some("mail.example.com"),
        imap_port: Some(993),
        smtp_host: Some("mail.example.com"),
        smtp_port: Some(465),
        jmap_url: Some("https://mail.example.com/.well-known/jmap"),
        caldav_url: Some("https://mail.example.com/dav/cal/"),
        quirks: ProviderQuirks {
            requires_imap_id: false,
            disable_sasl_ir: false,
            caldav_read_only: false,
            caldav_warning: None,
            preserve_caldav_primary_path: false,
            mutf7_folders: false,
            daily_mb_cap_recommended: 4096,
            auth_method: "app-password",
        },
        notes: "Override jmap_url/caldav_url/imap_host in config.toml for your self-hosted Stalwart domain.",
    },
    ProviderPreset {
        id: "163",
        display_name: "NetEase 163 Mail (Coremail)",
        domains: &["163.com"],
        imap_host: Some("imap.163.com"),
        imap_port: Some(993),
        smtp_host: Some("smtp.163.com"),
        smtp_port: Some(465),
        jmap_url: None,
        caldav_url: None,
        quirks: ProviderQuirks {
            requires_imap_id: true,
            disable_sasl_ir: true,
            caldav_read_only: false,
            caldav_warning: None,
            preserve_caldav_primary_path: false,
            mutf7_folders: true,
            daily_mb_cap_recommended: 512,
            auth_method: "app-password",
        },
        notes: "Requires non-empty RFC 2971 IMAP ID right after login (else `Unsafe Login`) and mUTF-7 Chinese folder decoding.",
    },
    ProviderPreset {
        id: "126",
        display_name: "NetEase 126 / Yeah Mail (Coremail)",
        domains: &["126.com", "yeah.net"],
        imap_host: Some("imap.126.com"),
        imap_port: Some(993),
        smtp_host: Some("smtp.126.com"),
        smtp_port: Some(465),
        jmap_url: None,
        caldav_url: None,
        quirks: ProviderQuirks {
            requires_imap_id: true,
            disable_sasl_ir: true,
            caldav_read_only: false,
            caldav_warning: None,
            preserve_caldav_primary_path: false,
            mutf7_folders: true,
            daily_mb_cap_recommended: 512,
            auth_method: "app-password",
        },
        notes: "Requires non-empty RFC 2971 IMAP ID and mUTF-7 folder decoding.",
    },
    ProviderPreset {
        id: "qq",
        display_name: "QQ Mail / Foxmail",
        domains: &["qq.com", "foxmail.com"],
        imap_host: Some("imap.qq.com"),
        imap_port: Some(993),
        smtp_host: Some("smtp.qq.com"),
        smtp_port: Some(465),
        jmap_url: None,
        caldav_url: Some("https://dav.qq.com/"),
        quirks: ProviderQuirks {
            requires_imap_id: true,
            disable_sasl_ir: true,
            caldav_read_only: false,
            caldav_warning: None,
            preserve_caldav_primary_path: false,
            mutf7_folders: true,
            daily_mb_cap_recommended: 512,
            auth_method: "app-password",
        },
        notes: "Use QQ IMAP authorization code (not account password). SASL-IR disabled and empty STATUS replies tolerated.",
    },
    ProviderPreset {
        id: "wecom",
        display_name: "Tencent Exmail / WeCom Mail",
        domains: &["exmail.qq.com"],
        imap_host: Some("imap.exmail.qq.com"),
        imap_port: Some(993),
        smtp_host: Some("smtp.exmail.qq.com"),
        smtp_port: Some(465),
        jmap_url: None,
        caldav_url: None,
        quirks: ProviderQuirks {
            requires_imap_id: true,
            disable_sasl_ir: true,
            caldav_read_only: false,
            caldav_warning: None,
            preserve_caldav_primary_path: false,
            mutf7_folders: true,
            daily_mb_cap_recommended: 1024,
            auth_method: "app-password",
        },
        notes: "Enterprise WeCom Mail requires client-specific app password and mUTF-7 folder decoding.",
    },
    ProviderPreset {
        id: "aliyun",
        display_name: "Alibaba Cloud / Aliyun Mail",
        domains: &["aliyun.com", "mxhichina.com"],
        imap_host: Some("imap.qiye.aliyun.com"),
        imap_port: Some(993),
        smtp_host: Some("smtp.qiye.aliyun.com"),
        smtp_port: Some(465),
        jmap_url: None,
        caldav_url: None,
        quirks: ProviderQuirks {
            requires_imap_id: true,
            disable_sasl_ir: false,
            caldav_read_only: false,
            caldav_warning: None,
            preserve_caldav_primary_path: false,
            mutf7_folders: true,
            daily_mb_cap_recommended: 1024,
            auth_method: "app-password",
        },
        notes: "Supports Coremail-style IMAP ID and GB18030/mUTF-7 folders.",
    },
    ProviderPreset {
        id: "feishu",
        display_name: "Feishu / Lark Calendar (CalDAV Read-Only)",
        domains: &["feishu.cn", "larksuite.com"],
        imap_host: None,
        imap_port: None,
        smtp_host: None,
        smtp_port: None,
        jmap_url: None,
        caldav_url: Some("https://caldav.feishu.cn/"),
        quirks: ProviderQuirks {
            requires_imap_id: false,
            disable_sasl_ir: false,
            caldav_read_only: true,
            caldav_warning: Some(
                "WARNING: Feishu/Lark CalDAV is strictly read-only. Calendar mutations must stay local or use the official Lark Open API.",
            ),
            preserve_caldav_primary_path: false,
            mutf7_folders: false,
            daily_mb_cap_recommended: 512,
            auth_method: "app-password",
        },
        notes: "Feishu CalDAV supports read-only event sync; wardbox blocks remote CalDAV PUT/DELETE writes automatically.",
    },
    ProviderPreset {
        id: "dingtalk",
        display_name: "DingTalk Calendar (CalDAV /primary/)",
        domains: &["dingtalk.com"],
        imap_host: None,
        imap_port: None,
        smtp_host: None,
        smtp_port: None,
        jmap_url: None,
        caldav_url: Some("https://calendar.dingtalk.com/dav/users/{user}/primary/"),
        quirks: ProviderQuirks {
            requires_imap_id: false,
            disable_sasl_ir: false,
            caldav_read_only: false,
            caldav_warning: Some(
                "NOTE: DingTalk CalDAV requires preserving the trailing `/primary/` path segment; do not strip or rewrite it.",
            ),
            preserve_caldav_primary_path: true,
            mutf7_folders: false,
            daily_mb_cap_recommended: 512,
            auth_method: "app-password",
        },
        notes: "Preserves DingTalk's mandatory `/primary/` CalDAV collection suffix.",
    },
    ProviderPreset {
        id: "yahoo",
        display_name: "Yahoo Mail & Calendar",
        domains: &["yahoo.com", "ymail.com"],
        imap_host: Some("imap.mail.yahoo.com"),
        imap_port: Some(993),
        smtp_host: Some("smtp.mail.yahoo.com"),
        smtp_port: Some(465),
        jmap_url: None,
        caldav_url: Some("https://caldav.calendar.yahoo.com/"),
        quirks: ProviderQuirks {
            requires_imap_id: false,
            disable_sasl_ir: false,
            caldav_read_only: false,
            caldav_warning: None,
            preserve_caldav_primary_path: false,
            mutf7_folders: false,
            daily_mb_cap_recommended: 1024,
            auth_method: "app-password",
        },
        notes: "Requires a Yahoo app-specific password.",
    },
    ProviderPreset {
        id: "zoho",
        display_name: "Zoho Mail & Calendar",
        domains: &["zoho.com", "zohomail.com"],
        imap_host: Some("imap.zoho.com"),
        imap_port: Some(993),
        smtp_host: Some("smtp.zoho.com"),
        smtp_port: Some(465),
        jmap_url: None,
        caldav_url: Some("https://calendar.zoho.com/caldav/"),
        quirks: ProviderQuirks {
            requires_imap_id: false,
            disable_sasl_ir: false,
            caldav_read_only: false,
            caldav_warning: None,
            preserve_caldav_primary_path: false,
            mutf7_folders: false,
            daily_mb_cap_recommended: 1024,
            auth_method: "app-password",
        },
        notes: "Standard IMAP/SMTP + CalDAV with app-specific password.",
    },
];

pub fn provider_presets() -> &'static [ProviderPreset] {
    PROVIDER_PRESETS
}

pub fn provider_by_id(id: &str) -> Option<&'static ProviderPreset> {
    let needle = id.trim().to_ascii_lowercase();
    PROVIDER_PRESETS.iter().find(|p| p.id == needle)
}

pub fn provider_for_email(email: &str) -> Option<&'static ProviderPreset> {
    let domain = email.trim().rsplit_once('@')?.1.to_ascii_lowercase();
    PROVIDER_PRESETS
        .iter()
        .find(|p| p.domains.iter().any(|d| *d == domain))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    #[serde(default = "default_max_consecutive_errors")]
    pub max_consecutive_errors: u32,
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u64,
    #[serde(default = "default_max_requests_per_minute")]
    pub max_requests_per_minute: u32,
}

fn default_max_consecutive_errors() -> u32 {
    5
}

fn default_cooldown_secs() -> u64 {
    300
}

fn default_max_requests_per_minute() -> u32 {
    60
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            max_consecutive_errors: default_max_consecutive_errors(),
            cooldown_secs: default_cooldown_secs(),
            max_requests_per_minute: default_max_requests_per_minute(),
        }
    }
}

fn default_daily_sync_mb() -> u64 {
    1024
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountConfig {
    pub id: String,
    pub email: String,
    pub provider: String,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default = "default_daily_sync_mb")]
    pub daily_sync_mb: u64,
    /// Reference only (e.g. `fnox:WARDBOX_IMAP_PASSWORD`, `env:WARDBOX_FASTMAIL_TOKEN`,
    /// `file:~/.config/wardbox/token`, or `keyring:wardbox/work`).
    /// Never store raw plaintext passwords in config.toml.
    #[serde(default)]
    pub secret_ref: Option<String>,
    #[serde(default)]
    pub imap_host: Option<String>,
    #[serde(default)]
    pub imap_port: Option<u16>,
    /// Default `true`. `Some(false)` is ONLY allowed for loopback (`127.0.0.1`/`localhost`)
    /// testing or local bridges such as Proton Mail Bridge.
    #[serde(default)]
    pub imap_tls: Option<bool>,
    #[serde(default)]
    pub smtp_host: Option<String>,
    #[serde(default)]
    pub smtp_port: Option<u16>,
    /// Default `true`. `Some(false)` is ONLY allowed for loopback (`127.0.0.1`/`localhost`)
    /// testing or local bridges such as Proton Mail Bridge.
    #[serde(default)]
    pub smtp_tls: Option<bool>,
    #[serde(default)]
    pub jmap_url: Option<String>,
    #[serde(default)]
    pub caldav_url: Option<String>,
    #[serde(default)]
    pub caldav_secret_ref: Option<String>,
    #[serde(default)]
    pub oauth_client_id_ref: Option<String>,
    #[serde(default)]
    pub oauth_client_secret_ref: Option<String>,
    #[serde(default)]
    pub oauth_refresh_token_ref: Option<String>,
    #[serde(default)]
    pub oauth_access_token_ref: Option<String>,
    #[serde(default)]
    pub oauth_token_url: Option<String>,
    /// Read-only `.ics` / `webcal://` calendar subscription URLs (Proton Calendar, Google secret address, etc.).
    #[serde(default)]
    pub ics_urls: Vec<String>,
    /// Optional override for Microsoft Graph calendarView endpoint (defaults to `/v1.0/me/calendarView` on OAuth Outlook accounts).
    #[serde(default)]
    pub microsoft_graph_url: Option<String>,
    /// Optional Microsoft Entra tenant slug (`common`, `consumers`, `organizations`, domain, or tenant UUID).
    #[serde(default)]
    pub microsoft_tenant: Option<String>,
    /// Enable local macOS Calendar.app sync via JXA (`osascript`, macOS only).
    #[serde(default)]
    pub apple_calendar: bool,
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerConfig,
}

/// Resolved BYO OAuth2 refresh credentials where `client_secret` is optional
/// (required for Google Desktop OAuth, omitted for Microsoft Entra public-client PKCE).
#[derive(Debug)]
pub struct ResolvedOAuthCreds {
    pub client_id: SecretString,
    pub client_secret: Option<SecretString>,
    pub refresh_token: SecretString,
}

impl Default for AccountConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            email: String::new(),
            provider: String::new(),
            proxy_url: None,
            daily_sync_mb: default_daily_sync_mb(),
            secret_ref: None,
            imap_host: None,
            imap_port: None,
            imap_tls: None,
            smtp_host: None,
            smtp_port: None,
            smtp_tls: None,
            jmap_url: None,
            caldav_url: None,
            caldav_secret_ref: None,
            oauth_client_id_ref: None,
            oauth_client_secret_ref: None,
            oauth_refresh_token_ref: None,
            oauth_access_token_ref: None,
            oauth_token_url: None,
            ics_urls: Vec::new(),
            microsoft_graph_url: None,
            microsoft_tenant: None,
            apple_calendar: false,
            circuit_breaker: CircuitBreakerConfig::default(),
        }
    }
}

impl AccountConfig {
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            bail!("account id cannot be empty");
        }
        if !self.email.contains('@') {
            bail!("account `{}` has invalid email `{}`", self.id, self.email);
        }
        if self.daily_sync_mb == 0 {
            bail!("account `{}` daily_sync_mb must be > 0", self.id);
        }
        if let Some(proxy) = &self.proxy_url {
            validate_proxy_url(proxy)
                .with_context(|| format!("invalid proxy_url on account `{}`", self.id))?;
        }
        for (field, value) in [
            ("secret_ref", &self.secret_ref),
            ("caldav_secret_ref", &self.caldav_secret_ref),
            ("oauth_client_id_ref", &self.oauth_client_id_ref),
            ("oauth_client_secret_ref", &self.oauth_client_secret_ref),
            ("oauth_refresh_token_ref", &self.oauth_refresh_token_ref),
            ("oauth_access_token_ref", &self.oauth_access_token_ref),
        ] {
            if let Some(secret_ref) = value {
                validate_secret_ref(secret_ref)
                    .with_context(|| format!("invalid {field} on account `{}`", self.id))?;
            }
        }
        for feed_url in &self.ics_urls {
            validate_calendar_feed_url(feed_url)
                .with_context(|| format!("invalid ics_urls entry on account `{}`", self.id))?;
        }
        if let Some(caldav_url) = &self.caldav_url {
            validate_calendar_feed_url(caldav_url)
                .with_context(|| format!("invalid caldav_url on account `{}`", self.id))?;
        }
        if let Some(graph_url) = &self.microsoft_graph_url {
            validate_calendar_feed_url(graph_url)
                .with_context(|| format!("invalid microsoft_graph_url on account `{}`", self.id))?;
        }
        if let Some(tenant) = &self.microsoft_tenant {
            validate_microsoft_tenant(tenant)
                .with_context(|| format!("invalid microsoft_tenant on account `{}`", self.id))?;
        }
        if self.imap_tls == Some(false) {
            let host = self.effective_imap_host().unwrap_or("");
            if !should_bypass_proxy(host) {
                bail!(
                    "account `{}` cannot disable imap_tls for non-loopback host `{host}`",
                    self.id
                );
            }
        }
        if self.smtp_tls == Some(false) {
            let host = self.effective_smtp_host().unwrap_or("");
            if !should_bypass_proxy(host) {
                bail!(
                    "account `{}` cannot disable smtp_tls for non-loopback host `{host}`",
                    self.id
                );
            }
        }
        if self.provider == "dingtalk"
            && let Some(url) = &self.caldav_url
            && !url.contains("/primary")
        {
            bail!(
                "dingtalk account `{}` caldav_url must preserve the mandatory `/primary/` path segment",
                self.id
            );
        }
        Ok(())
    }

    pub fn effective_imap_host(&self) -> Option<&str> {
        self.imap_host
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.preset().and_then(|p| p.imap_host))
    }

    pub fn effective_imap_port(&self) -> u16 {
        self.imap_port
            .or_else(|| self.preset().and_then(|p| p.imap_port))
            .unwrap_or(993)
    }

    pub fn effective_imap_tls(&self) -> bool {
        self.imap_tls.unwrap_or(true)
    }

    pub fn effective_smtp_host(&self) -> Option<&str> {
        self.smtp_host
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.preset().and_then(|p| p.smtp_host))
    }

    pub fn effective_smtp_port(&self) -> u16 {
        self.smtp_port
            .or_else(|| self.preset().and_then(|p| p.smtp_port))
            .unwrap_or(465)
    }

    pub fn effective_smtp_tls(&self) -> bool {
        self.smtp_tls.unwrap_or(true)
    }

    pub fn effective_jmap_url(&self) -> Option<&str> {
        self.jmap_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.preset().and_then(|p| p.jmap_url))
    }

    pub fn effective_caldav_url(&self) -> Option<&str> {
        self.caldav_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.preset().and_then(|p| p.caldav_url))
    }

    /// Resolves the effective CalDAV URL; leaves explicit `caldav_url` untouched,
    /// and expands the `gmail` preset base `https://apidata.googleusercontent.com/caldav/v2/`
    /// with `{email}/events`.
    pub fn resolved_caldav_url(&self) -> Option<String> {
        if let Some(explicit) = self
            .caldav_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(explicit.to_string());
        }
        let preset_url = self.preset().and_then(|p| p.caldav_url)?;
        if preset_url == "https://apidata.googleusercontent.com/caldav/v2/" {
            let email = self.email.trim();
            if !email.is_empty() {
                return Some(format!("{preset_url}{email}/events"));
            }
        }
        Some(preset_url.to_string())
    }

    pub fn effective_oauth_token_url(&self) -> &str {
        self.oauth_token_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_GOOGLE_OAUTH_TOKEN_URL)
    }

    pub fn effective_microsoft_tenant(&self) -> &str {
        self.microsoft_tenant
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_MICROSOFT_TENANT)
    }

    /// Returns explicit `microsoft_graph_url` if set, else the default Graph `/me/calendarView`
    /// URL when this is an Outlook/Microsoft 365 account with an OAuth token ref configured.
    pub fn effective_microsoft_graph_url(&self) -> Option<&str> {
        if let Some(explicit) = self
            .microsoft_graph_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(explicit);
        }
        let is_outlook = self.provider.eq_ignore_ascii_case("outlook")
            || self.preset().is_some_and(|p| p.id == "outlook");
        let has_oauth =
            self.oauth_refresh_token_ref.is_some() || self.oauth_access_token_ref.is_some();
        if is_outlook && has_oauth {
            Some(DEFAULT_MICROSOFT_GRAPH_CALENDAR_VIEW_URL)
        } else {
            None
        }
    }

    /// Resolves the OAuth2 token endpoint URL: explicit `oauth_token_url` > Microsoft Entra
    /// token URL (when Microsoft/Outlook config is present) > `DEFAULT_GOOGLE_OAUTH_TOKEN_URL`.
    pub fn resolved_oauth_token_url(&self) -> Result<String> {
        if let Some(explicit) = self
            .oauth_token_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(explicit.to_string());
        }
        let is_microsoft = self.microsoft_graph_url.is_some()
            || self.microsoft_tenant.is_some()
            || self.provider.eq_ignore_ascii_case("outlook")
            || self.preset().is_some_and(|p| p.id == "outlook");
        if is_microsoft {
            microsoft_oauth_token_url(self.effective_microsoft_tenant())
        } else {
            Ok(DEFAULT_GOOGLE_OAUTH_TOKEN_URL.to_string())
        }
    }

    pub fn resolve_oauth_access_token_with_fnox_config(
        &self,
        fnox_config_path: Option<&Path>,
    ) -> Result<Option<SecretString>> {
        let Some(token_ref) = &self.oauth_access_token_ref else {
            return Ok(None);
        };
        resolve_secret_ref_with_fnox_config(token_ref, fnox_config_path).map(Some)
    }

    /// Resolves BYO OAuth2 refresh credentials where `oauth_client_secret_ref` is optional
    /// (required for Google Desktop OAuth, omitted for Microsoft Entra public-client PKCE).
    pub fn resolve_oauth_creds_optional_secret(
        &self,
        fnox_config_path: Option<&Path>,
    ) -> Result<Option<ResolvedOAuthCreds>> {
        let Some(refresh_ref) = &self.oauth_refresh_token_ref else {
            return Ok(None);
        };
        let client_id_ref = self.oauth_client_id_ref.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "account `{}` sets oauth_refresh_token_ref without oauth_client_id_ref",
                self.id
            )
        })?;
        let client_id = resolve_secret_ref_with_fnox_config(client_id_ref, fnox_config_path)?;
        let client_secret = match self.oauth_client_secret_ref.as_deref() {
            Some(secret_ref) => Some(resolve_secret_ref_with_fnox_config(
                secret_ref,
                fnox_config_path,
            )?),
            None => None,
        };
        let refresh_token = resolve_secret_ref_with_fnox_config(refresh_ref, fnox_config_path)?;
        Ok(Some(ResolvedOAuthCreds {
            client_id,
            client_secret,
            refresh_token,
        }))
    }

    pub fn resolve_secret(&self) -> Result<SecretString> {
        self.resolve_secret_with_fnox_config(None)
    }

    pub fn resolve_secret_with_fnox_config(
        &self,
        fnox_config_path: Option<&Path>,
    ) -> Result<SecretString> {
        let Some(secret_ref) = &self.secret_ref else {
            bail!("account `{}` has no secret_ref configured", self.id);
        };
        resolve_secret_ref_with_fnox_config(secret_ref, fnox_config_path)
    }

    pub fn resolve_caldav_secret_with_fnox_config(
        &self,
        fnox_config_path: Option<&Path>,
    ) -> Result<SecretString> {
        let Some(secret_ref) = self
            .caldav_secret_ref
            .as_deref()
            .or(self.secret_ref.as_deref())
        else {
            bail!(
                "account `{}` has neither caldav_secret_ref nor secret_ref configured",
                self.id
            );
        };
        resolve_secret_ref_with_fnox_config(secret_ref, fnox_config_path)
    }

    /// Resolves BYO OAuth2 credentials `(client_id, client_secret, refresh_token)` if `oauth_refresh_token_ref` is configured.
    pub fn resolve_oauth_creds(
        &self,
        fnox_config_path: Option<&Path>,
    ) -> Result<Option<(SecretString, SecretString, SecretString)>> {
        let Some(refresh_ref) = &self.oauth_refresh_token_ref else {
            return Ok(None);
        };
        let client_id_ref = self.oauth_client_id_ref.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "account `{}` sets oauth_refresh_token_ref without oauth_client_id_ref",
                self.id
            )
        })?;
        let client_secret_ref = self.oauth_client_secret_ref.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "account `{}` sets oauth_refresh_token_ref without oauth_client_secret_ref",
                self.id
            )
        })?;
        let client_id = resolve_secret_ref_with_fnox_config(client_id_ref, fnox_config_path)?;
        let client_secret =
            resolve_secret_ref_with_fnox_config(client_secret_ref, fnox_config_path)?;
        let refresh_token = resolve_secret_ref_with_fnox_config(refresh_ref, fnox_config_path)?;
        Ok(Some((client_id, client_secret, refresh_token)))
    }

    pub fn preset(&self) -> Option<&'static ProviderPreset> {
        provider_by_id(&self.provider).or_else(|| provider_for_email(&self.email))
    }
}

fn is_valid_fnox_ident(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn parse_fnox_ref(rest: &str) -> Result<(Option<&str>, &str)> {
    let trimmed = rest.trim();
    if let Some((profile, key)) = trimmed.split_once(':') {
        if key.contains(':') || !is_valid_fnox_ident(profile) || !is_valid_fnox_ident(key) {
            bail!(
                "invalid fnox secret_ref `fnox:{trimmed}`; expected `fnox:<SECRET_KEY>` or `fnox:<PROFILE>:<SECRET_KEY>`"
            );
        }
        Ok((Some(profile), key))
    } else {
        if !is_valid_fnox_ident(trimmed) {
            bail!(
                "invalid fnox secret_ref `fnox:{trimmed}`; expected `fnox:<SECRET_KEY>` or `fnox:<PROFILE>:<SECRET_KEY>`"
            );
        }
        Ok((None, trimmed))
    }
}

fn parse_keyring_ref(rest: &str) -> Result<(&str, &str)> {
    let trimmed = rest.trim();
    let Some((service, account)) = trimmed.split_once('/') else {
        bail!("invalid keyring secret_ref `{trimmed}`; expected `keyring:<SERVICE>/<ACCOUNT>`");
    };
    if service.trim().is_empty() || account.trim().is_empty() {
        bail!(
            "invalid keyring secret_ref `{trimmed}`; both <SERVICE> and <ACCOUNT> must be non-empty"
        );
    }
    Ok((service.trim(), account.trim()))
}

fn expand_tilde(path_str: &str) -> PathBuf {
    if let Some(rest) = path_str.strip_prefix("~/") {
        home_dir().join(rest)
    } else if path_str == "~" {
        home_dir()
    } else {
        PathBuf::from(path_str)
    }
}

pub fn validate_secret_ref(secret_ref: &str) -> Result<()> {
    let trimmed = secret_ref.trim();
    if let Some(rest) = trimmed.strip_prefix("fnox:") {
        parse_fnox_ref(rest)?;
        return Ok(());
    }
    if let Some(var) = trimmed.strip_prefix("env:") {
        if var.is_empty() || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            bail!("invalid env secret_ref `{trimmed}`");
        }
        return Ok(());
    }
    if let Some(rest) = trimmed.strip_prefix("keyring:") {
        parse_keyring_ref(rest)?;
        return Ok(());
    }
    if let Some(rest) = trimmed.strip_prefix("keychain:") {
        // Backwards-compatible alias for `keyring:<SERVICE>/<ACCOUNT>`.
        parse_keyring_ref(rest)?;
        return Ok(());
    }
    if let Some(path) = trimmed.strip_prefix("file:") {
        if path.trim().is_empty() {
            bail!("empty file secret_ref");
        }
        return Ok(());
    }
    bail!(
        "refusing to store raw secret in config.toml; secret_ref must start with `fnox:`, `env:`, `file:`, or `keyring:`"
    )
}

pub fn resolve_secret_ref(secret_ref: &str) -> Result<SecretString> {
    resolve_secret_ref_with_fnox_config(secret_ref, None)
}

pub fn resolve_secret_ref_with_fnox_config(
    secret_ref: &str,
    fnox_config_path: Option<&Path>,
) -> Result<SecretString> {
    validate_secret_ref(secret_ref)?;
    let trimmed = secret_ref.trim();

    if let Some(rest) = trimmed.strip_prefix("fnox:") {
        let (profile, key) = parse_fnox_ref(rest)?;
        let mut cmd = Command::new("fnox");
        cmd.arg("--no-color").arg("--non-interactive");
        if let Some(cfg_path) = fnox_config_path {
            cmd.arg("--no-daemon").arg("-c").arg(cfg_path);
        }
        if let Some(prof) = profile {
            cmd.arg("-P").arg(prof);
        }
        cmd.arg("get").arg(key);

        let output = cmd.output().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                anyhow::anyhow!(
                    "fnox binary not found on PATH while resolving `{trimmed}`; install fnox (`mise use -g fnox`) or use `env:`, `file:`, or `keyring:`"
                )
            } else {
                anyhow::anyhow!("failed to execute `fnox` while resolving `{trimmed}`: {err}")
            }
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "fnox failed to resolve `{trimmed}` (exit {}): {}",
                output.status,
                stderr.trim()
            );
        }
        let raw = String::from_utf8(output.stdout)
            .with_context(|| format!("fnox returned non-UTF-8 secret for `{trimmed}`"))?;
        let val = raw.trim_end_matches(['\r', '\n']);
        if val.is_empty() {
            bail!("fnox returned an empty secret for `{trimmed}`");
        }
        return Ok(SecretString::from(val.to_string()));
    }

    if let Some(var) = trimmed.strip_prefix("env:") {
        let val = std::env::var(var)
            .with_context(|| format!("environment variable `{var}` is not set"))?;
        if val.is_empty() {
            bail!("environment variable `{var}` is empty");
        }
        return Ok(SecretString::from(val));
    }

    if let Some(path_str) = trimmed.strip_prefix("file:") {
        let expanded = expand_tilde(path_str.trim());
        let val = fs::read_to_string(&expanded)
            .with_context(|| format!("failed reading secret file `{}`", expanded.display()))?;
        let clean = val.trim_end_matches(['\r', '\n']).trim().to_string();
        if clean.is_empty() {
            bail!("secret file `{}` is empty", expanded.display());
        }
        return Ok(SecretString::from(clean));
    }

    if let Some(rest) = trimmed
        .strip_prefix("keyring:")
        .or_else(|| trimmed.strip_prefix("keychain:"))
    {
        let (service, account) = parse_keyring_ref(rest)?;
        return resolve_os_keyring_secret(service, account);
    }

    bail!("unsupported secret_ref `{trimmed}`")
}

fn resolve_os_keyring_secret(service: &str, account: &str) -> Result<SecretString> {
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("security")
            .args(["find-generic-password", "-s", service, "-a", account, "-w"])
            .output()
            .with_context(|| {
                format!("failed executing macOS `security` for keyring `{service}/{account}`")
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "macOS Keychain lookup failed for `{service}/{account}` (exit {}): {}",
                output.status,
                stderr.trim()
            );
        }
        let raw = String::from_utf8(output.stdout)
            .with_context(|| format!("non-UTF-8 secret in macOS Keychain `{service}/{account}`"))?;
        let clean = raw.trim_end_matches(['\r', '\n']);
        if clean.is_empty() {
            bail!("macOS Keychain secret `{service}/{account}` is empty");
        }
        Ok(SecretString::from(clean.to_string()))
    }
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("secret-tool")
            .args(["lookup", "service", service, "account", account])
            .output()
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    anyhow::anyhow!(
                        "`secret-tool` (libsecret) not found on PATH for keyring `{service}/{account}`; install libsecret-tools or use `fnox:` / `env:` / `file:`"
                    )
                } else {
                    anyhow::anyhow!(
                        "failed executing `secret-tool` for keyring `{service}/{account}`: {err}"
                    )
                }
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "Linux secret-tool lookup failed for `{service}/{account}` (exit {}): {}",
                output.status,
                stderr.trim()
            );
        }
        let raw = String::from_utf8(output.stdout)
            .with_context(|| format!("non-UTF-8 secret in Linux keyring `{service}/{account}`"))?;
        let clean = raw.trim_end_matches(['\r', '\n']);
        if clean.is_empty() {
            bail!("Linux keyring secret `{service}/{account}` is empty");
        }
        Ok(SecretString::from(clean.to_string()))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (service, account);
        bail!(
            "OS keyring lookup (`keyring:`) is only supported on macOS and Linux; use `fnox:`, `env:`, or `file:` on this platform"
        )
    }
}

/// Stores a secret in `fnox` by piping `value` over stdin to `fnox set` (never exposing
/// the secret in process CLI argv).
pub fn store_secret_in_fnox(
    key: &str,
    value: &str,
    profile: Option<&str>,
    provider: Option<&str>,
    config_path: Option<&Path>,
) -> Result<()> {
    if !is_valid_fnox_ident(key) {
        bail!("invalid fnox secret key `{key}`");
    }
    if value.is_empty() {
        bail!("cannot store empty secret value for `{key}`");
    }
    if let Some(prof) = profile
        && !is_valid_fnox_ident(prof)
    {
        bail!("invalid fnox profile `{prof}`");
    }

    let mut cmd = Command::new("fnox");
    cmd.arg("--no-color").arg("--non-interactive");
    if let Some(cfg_path) = config_path {
        cmd.arg("--no-daemon").arg("-c").arg(cfg_path);
    }
    if let Some(prof) = profile {
        cmd.arg("-P").arg(prof);
    }
    cmd.arg("set").arg(key);
    if let Some(prov) = provider {
        cmd.arg("--provider").arg(prov);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            anyhow::anyhow!(
                "fnox binary not found on PATH while storing `{key}`; install fnox (`mise use -g fnox`)"
            )
        } else {
            anyhow::anyhow!("failed to spawn `fnox set {key}`: {err}")
        }
    })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(value.as_bytes())
            .with_context(|| format!("failed piping secret value to `fnox set {key}`"))?;
    }

    let output = child
        .wait_with_output()
        .with_context(|| format!("failed waiting for `fnox set {key}`"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "fnox failed to store `{key}` (exit {}): {}",
            output.status,
            stderr.trim()
        );
    }
    Ok(())
}

/// Generates a commit-safe `fnox.toml` template pre-populated with wardbox secret keys
/// for `keychain`, `age`, `1password`, or `bitwarden`.
pub fn generate_fnox_toml_template(provider: &str) -> String {
    let normalized = provider.trim().to_ascii_lowercase();
    let (provider_name, provider_block) = match normalized.as_str() {
        "age" => (
            "age",
            r#"[providers.age]
type = "age"
# Replace with your age public key (`age-keygen -o ~/.config/fnox/age.txt`)
recipients = ["age1replace_with_your_public_key"]"#,
        ),
        "1password" | "op" => (
            "op",
            r#"[providers.op]
type = "1password"
vault = "Private""#,
        ),
        "bitwarden" | "bw" => (
            "bitwarden",
            r#"[providers.bitwarden]
type = "bitwarden""#,
        ),
        _ => (
            "keychain",
            r#"[providers.keychain]
type = "keychain"
service = "wardbox""#,
        ),
    };

    format!(
        r#"# wardbox — fnox secret manifest (commit-safe: contains ZERO plaintext secrets)
# Store values via stdin (never CLI argv):
#   printf '%s' "$SECRET" | fnox set WARDBOX_IMAP_PASSWORD
# Or run wardbox with all secrets injected automatically:
#   fnox exec -- wardbox sync

default_provider = "{provider_name}"

{provider_block}

[secrets]
WARDBOX_IMAP_PASSWORD = {{ description = "IMAP/SMTP app-specific password", if_missing = "warn" }}
WARDBOX_JMAP_TOKEN = {{ description = "Fastmail / Stalwart JMAP API bearer token", if_missing = "warn" }}
WARDBOX_CALDAV_PASSWORD = {{ description = "CalDAV app password (optional; falls back to secret_ref)", if_missing = "warn" }}
WARDBOX_GOOGLE_CLIENT_ID = {{ description = "Personal BYO GCP OAuth2 Desktop Client ID", if_missing = "warn" }}
WARDBOX_GOOGLE_CLIENT_SECRET = {{ description = "Personal BYO GCP OAuth2 Desktop Client Secret", if_missing = "warn" }}
WARDBOX_GOOGLE_REFRESH_TOKEN = {{ description = "Personal BYO GCP OAuth2 refresh token (In Production)", if_missing = "warn" }}
WARDBOX_MICROSOFT_CLIENT_ID = {{ description = "Personal BYO Microsoft Entra ID Application (client) ID", if_missing = "warn" }}
WARDBOX_MICROSOFT_CLIENT_SECRET = {{ description = "Optional Microsoft Entra client secret (omit for public Desktop PKCE)", if_missing = "warn" }}
WARDBOX_MICROSOFT_REFRESH_TOKEN = {{ description = "Personal BYO Microsoft Entra OAuth2 refresh token", if_missing = "warn" }}
WARDBOX_TURSO_AUTH_TOKEN = {{ description = "Optional Turso Cloud remote sync auth token", if_missing = "warn" }}
WARDBOX_TURSO_ENCRYPTION_KEY = {{ description = "Optional Turso Cloud remote encryption key (base64)", if_missing = "warn" }}
"#
    )
}

/// Validates per-account proxy URLs (`socks5h://`, `socks5://`, `http://`, `https://`).
pub fn validate_proxy_url(url: &str) -> Result<()> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        bail!("proxy URL cannot be empty");
    }
    let rest = if let Some(r) = trimmed.strip_prefix("socks5h://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("socks5://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else {
        bail!(
            "unsupported proxy scheme in `{trimmed}`; allowed: socks5h://, socks5://, http://, https://"
        );
    };
    if rest.is_empty() || rest.starts_with('/') {
        bail!("proxy URL `{trimmed}` is missing host");
    }
    let host_port = rest.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(rest);
    let host_port = host_port.split('/').next().unwrap_or("");
    if host_port.is_empty() {
        bail!("proxy URL `{trimmed}` has empty host");
    }
    if let Some((host, port_str)) = host_port.rsplit_once(':')
        && !host.starts_with('[')
    {
        if host.is_empty() {
            bail!("proxy URL `{trimmed}` has empty host");
        }
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid proxy port `{port_str}` in `{trimmed}`"))?;
        if port == 0 {
            bail!("proxy port cannot be 0 in `{trimmed}`");
        }
    }
    Ok(())
}

/// Loopback OAuth callbacks and local bridges (e.g. Proton Mail Bridge) must never be proxied.
pub fn should_bypass_proxy(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "[::1]" || h.ends_with(".localhost")
}

/// Returns `true` when `host` is a loopback IP (`127.0.0.0/8`, `::1`) or loopback hostname
/// (`localhost`, `*.localhost`, with or without trailing dot or IPv6 brackets).
pub fn is_loopback_host(host: &str) -> bool {
    let unbracketed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let lower = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    match unbracketed.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => should_bypass_proxy(&lower),
    }
}

/// Normalizes `webcal://` -> `https://` and enforces SSRF/scheme hygiene for calendar feed,
/// CalDAV, and Graph endpoints:
/// - `https://`: allowed for non-empty hosts, rejecting link-local / ULA / cloud metadata /
///   unspecified / IPv4-mapped loopback IPs and hostnames (`169.254.0.0/16`, `fe80::/10`,
///   `fc00::/7` incl. AWS IPv6 IMDS `fd00:ec2::254`, `[::ffff:127.0.0.0/8]`, `0.0.0.0`, `::`,
///   `100.100.100.200`, `metadata.google.internal`, `metadata.goog`).
/// - `http://`: allowed ONLY for loopback hosts (`127.0.0.1`, `localhost`, `::1`, `[::1]`,
///   `*.localhost`) for local testing and bridges.
/// - All other schemes (`file://`, `ftp://`, `gopher://`, `data:`, etc.) and control chars are rejected.
pub fn normalize_and_validate_calendar_url(url: &str) -> Result<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        bail!("calendar URL cannot be empty");
    }
    if trimmed.chars().any(char::is_control) {
        bail!("calendar URL contains forbidden control characters");
    }

    let normalized = if trimmed.len() >= 9 && trimmed[..9].eq_ignore_ascii_case("webcal://") {
        format!("https://{}", &trimmed[9..])
    } else {
        trimmed.to_string()
    };

    let parsed = reqwest::Url::parse(&normalized)
        .with_context(|| format!("invalid calendar URL `{trimmed}`"))?;
    let host_raw = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| anyhow::anyhow!("calendar URL `{trimmed}` is missing host"))?;
    let host_unbracketed = host_raw.trim_start_matches('[').trim_end_matches(']');
    let host_lower = host_unbracketed.trim_end_matches('.').to_ascii_lowercase();

    let is_ip = host_unbracketed.parse::<IpAddr>().ok();
    let is_loopback = is_loopback_host(host_raw);

    let is_blocked_metadata_or_unspecified = match is_ip {
        Some(IpAddr::V4(v4)) => {
            v4.is_link_local() || v4.is_unspecified() || v4.octets() == [100, 100, 100, 200]
        }
        Some(IpAddr::V6(v6)) => {
            let segs = v6.segments();
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_unique_local = (segs[0] & 0xfe00) == 0xfc00;
            let mapped_blocked = v6
                .to_ipv4_mapped()
                .or_else(|| v6.to_ipv4())
                .is_some_and(|v4| {
                    v4.is_loopback()
                        || v4.is_link_local()
                        || v4.is_unspecified()
                        || v4.octets() == [100, 100, 100, 200]
                });
            v6.is_unspecified() || is_link_local || is_unique_local || mapped_blocked
        }
        None => {
            host_lower.is_empty()
                || host_lower == "metadata.google.internal"
                || host_lower == "metadata.goog"
                || host_lower.ends_with(".metadata.google.internal")
                || host_lower == "169.254.169.254"
                || host_lower == "100.100.100.200"
                || host_lower == "0.0.0.0"
        }
    };

    match parsed.scheme() {
        "https" => {
            if is_blocked_metadata_or_unspecified {
                bail!(
                    "calendar URL `{trimmed}` targets a blocked metadata, link-local, or unspecified host"
                );
            }
        }
        "http" => {
            if !is_loopback {
                bail!(
                    "calendar URL `{trimmed}` uses cleartext http:// for non-loopback host `{host_raw}` (use https:// or loopback)"
                );
            }
        }
        other => {
            bail!(
                "unsupported calendar URL scheme `{other}` in `{trimmed}` (allowed: https://, webcal://, or loopback http://)"
            );
        }
    }

    Ok(parsed.to_string())
}

/// Validates a calendar feed or Graph endpoint URL against SSRF and scheme rules.
pub fn validate_calendar_feed_url(url: &str) -> Result<()> {
    normalize_and_validate_calendar_url(url).map(|_| ())
}

/// Validates an Azure / Microsoft Entra ID tenant slug (`common`, `consumers`, `organizations`,
/// domain, or tenant UUID): non-empty, ASCII alphanumeric + `-` + `.` only.
pub fn validate_microsoft_tenant(tenant: &str) -> Result<String> {
    let trimmed = tenant.trim();
    if trimmed.is_empty() {
        bail!("microsoft_tenant cannot be empty");
    }
    if trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
    {
        bail!(
            "invalid microsoft_tenant `{trimmed}` (allowed: ASCII letters, digits, `-`, `.`; e.g. `common`, `consumers`, `organizations`, domain, or UUID)"
        );
    }
    Ok(trimmed.to_string())
}

pub fn microsoft_oauth_authorize_url(tenant: &str) -> Result<String> {
    let validated = validate_microsoft_tenant(tenant)?;
    Ok(format!(
        "https://login.microsoftonline.com/{validated}/oauth2/v2.0/authorize"
    ))
}

pub fn microsoft_oauth_token_url(tenant: &str) -> Result<String> {
    let validated = validate_microsoft_tenant(tenant)?;
    Ok(format!(
        "https://login.microsoftonline.com/{validated}/oauth2/v2.0/token"
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WardboxConfig {
    #[serde(default = "default_ring")]
    pub default_ring: CapabilityRing,
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
    #[serde(default)]
    pub accounts: Vec<AccountConfig>,
    #[serde(default)]
    pub trusted_recipients: Vec<String>,
}

fn default_ring() -> CapabilityRing {
    CapabilityRing::Read
}

impl Default for WardboxConfig {
    fn default() -> Self {
        Self {
            default_ring: CapabilityRing::Read,
            data_dir: None,
            accounts: Vec::new(),
            trusted_recipients: Vec::new(),
        }
    }
}

impl WardboxConfig {
    pub fn validate(&self) -> Result<()> {
        for account in &self.accounts {
            account.validate()?;
        }
        for entry in &self.trusted_recipients {
            crate::policy::validate_trusted_recipient_entry(entry)?;
        }
        Ok(())
    }

    pub fn normalized_trusted_recipients(&self) -> Vec<String> {
        let mut out = Vec::new();
        for entry in &self.trusted_recipients {
            if let Ok(norm) = crate::policy::validate_trusted_recipient_entry(entry)
                && !out.contains(&norm)
            {
                out.push(norm);
            }
        }
        out
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config at {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config at {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(self)?;
        fs::write(path, body)
            .with_context(|| format!("failed to write config at {}", path.display()))?;
        Ok(())
    }
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn default_config_path() -> PathBuf {
    home_dir()
        .join(".config")
        .join("wardbox")
        .join("config.toml")
}

pub fn default_db_path() -> PathBuf {
    home_dir()
        .join(".local")
        .join("share")
        .join("wardbox")
        .join("wardbox.db")
}

/// Prints the gogcli-style BYO Google Cloud Platform OAuth setup guide.
/// Avoids bundled shared OAuth client IDs ($499-$4,500/yr CASA Tier 2 audit)
/// and warns to publish the OAuth Consent Screen to In Production to prevent
/// 7-day `invalid_grant` refresh-token expiration.
pub fn byo_google_oauth_guide() -> String {
    r#"wardbox — BYO Google Cloud OAuth2 Setup (Zero Shared Client ID / Zero CASA Tier 2 Cost)
========================================================================================

wardbox NEVER bundles a shared Google OAuth Client ID. Bundled shared OAuth apps that request
restricted Gmail scopes trigger Google's annual CASA Tier 2 security audit ($499-$4,500/yr)
and suffer shared rate-limit quota exhaustion.

Follow these 6 steps (same proven BYO-GCP workflow as gogcli):

  1. Open Google Cloud Console -> Create a personal project (e.g. `wardbox-personal`).
  2. Enable APIs:
       - Gmail API (or use IMAP XOAUTH2)
       - Google Calendar API / CalDAV API
  3. Configure OAuth Consent Screen:
       - User Type: External (or Internal if on Google Workspace)
       - Add your own Gmail address under Test Users while configuring.
       - CRITICAL: Click "PUBLISH APP" to flip Publishing Status to **In Production**!
         Why: Leaving the app in "Testing" causes Google to silently revoke refresh tokens
         every 7 days (`invalid_grant`). Flipping to **In Production** for personal use
         (without submitting for public verification) prevents the 7-day refresh-token death
         AND avoids the $499-$4,500/yr CASA Tier 2 audit.
  4. Create OAuth Client ID:
       - Application type: Desktop app
       - Download the JSON file to `~/.config/wardbox/google-client.json` (chmod 600).
  5. Configure `~/.config/wardbox/config.toml` using a secret reference (never raw tokens):
       [[accounts]]
       id = "gmail-main"
       email = "you@gmail.com"
       provider = "gmail"
       daily_sync_mb = 1024          # Keeps daily sync well below Gmail's 2.5 GB/day lockout
       secret_ref = "env:WARDBOX_GMAIL_TOKEN"
       # proxy_url = "socks5h://127.0.0.1:7890"  # Optional; loopback 127.0.0.1 OAuth is never proxied
  6. Note on loopback callbacks:
       wardbox always bypasses `proxy_url` for `127.0.0.1` / `localhost` so local OAuth
       redirect listeners succeed even behind Clash/Sing-box/SOCKS5 proxies.
"#
    .to_string()
}

/// Prints the BYO Microsoft Entra ID (Azure AD) OAuth2 PKCE setup guide.
/// Avoids bundled shared Microsoft OAuth Client IDs and shared tenant quotas.
pub fn byo_microsoft_oauth_guide() -> String {
    r#"wardbox — BYO Microsoft Entra ID OAuth2 Setup (Zero Shared Client ID / Public PKCE)
===================================================================================

wardbox NEVER bundles a shared Microsoft / Azure OAuth Client ID. Register your own
personal Entra ID application so tokens, consent, and Microsoft Graph limits stay 100%
under your control.

Follow these 6 steps:

  1. Open Microsoft Entra Admin Center (https://entra.microsoft.com) -> App registrations -> New registration.
  2. Configure registration:
       - Name: `wardbox-personal`
       - Supported account types:
           - Personal + Work/School -> use `--tenant common` (default)
           - Personal Outlook.com/Hotmail only -> use `--tenant consumers`
           - Single Microsoft 365 organization -> use `--tenant <your-tenant-id>`
       - Redirect URI: Platform **Mobile and desktop applications** -> `http://127.0.0.1`
  3. Authentication -> Advanced settings:
       - Enable "Allow public client flows" = **Yes** (no Client Secret required for PKCE).
  4. API permissions -> Add a permission -> Microsoft Graph -> Delegated permissions:
       - `Calendars.ReadWrite` (or `Calendars.Read` for read-only)
       - `offline_access` (required for refresh tokens)
  5. Store your Application (client) ID in `fnox` via stdin and run the loopback flow:
       printf '%s' "$CLIENT_ID" | fnox set WARDBOX_MICROSOFT_CLIENT_ID
       wardbox auth microsoft --client-id-ref fnox:WARDBOX_MICROSOFT_CLIENT_ID \
         --tenant common --save-to-fnox WARDBOX_MICROSOFT_REFRESH_TOKEN
  6. Configure `~/.config/wardbox/config.toml` using secret references (never raw tokens):
       [[accounts]]
       id = "outlook-main"
       email = "you@outlook.com"
       provider = "outlook"
       microsoft_tenant = "common"
       oauth_client_id_ref = "fnox:WARDBOX_MICROSOFT_CLIENT_ID"
       oauth_refresh_token_ref = "fnox:WARDBOX_MICROSOFT_REFRESH_TOKEN"
       # proxy_url = "socks5h://127.0.0.1:7890"  # Loopback 127.0.0.1 OAuth is never proxied
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_detection_and_quirks() {
        assert_eq!(provider_for_email("alice@gmail.com").unwrap().id, "gmail");
        assert_eq!(provider_for_email("u@163.com").unwrap().id, "163");
        assert!(provider_by_id("163").unwrap().quirks.requires_imap_id);
        assert!(provider_by_id("feishu").unwrap().quirks.caldav_read_only);
        assert!(
            provider_by_id("feishu")
                .unwrap()
                .quirks
                .caldav_warning
                .unwrap()
                .contains("read-only")
        );
        assert!(
            provider_by_id("dingtalk")
                .unwrap()
                .quirks
                .preserve_caldav_primary_path
        );
        assert!(
            provider_by_id("dingtalk")
                .unwrap()
                .caldav_url
                .unwrap()
                .ends_with("/primary/")
        );
    }

    #[test]
    fn proxy_validation_and_loopback_bypass() {
        assert!(validate_proxy_url("socks5h://127.0.0.1:7890").is_ok());
        assert!(validate_proxy_url("socks5://proxy.local:1080").is_ok());
        assert!(validate_proxy_url("http://user:pass@proxy.local:8080").is_ok());
        assert!(validate_proxy_url("ftp://bad:21").is_err());
        assert!(validate_proxy_url("socks5h://").is_err());
        assert!(should_bypass_proxy("127.0.0.1"));
        assert!(should_bypass_proxy("localhost"));
        assert!(should_bypass_proxy("::1"));
        assert!(!should_bypass_proxy("imap.gmail.com"));
    }

    #[test]
    fn config_rejects_raw_secret_and_roundtrips_secret_ref() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut cfg = WardboxConfig {
            default_ring: CapabilityRing::Read,
            data_dir: None,
            accounts: vec![AccountConfig {
                id: "fastmail".into(),
                email: "alice@fastmail.com".into(),
                provider: "fastmail".into(),
                proxy_url: Some("socks5h://127.0.0.1:7890".into()),
                daily_sync_mb: 1024,
                secret_ref: Some("fnox:personal:WARDBOX_JMAP_TOKEN".into()),
                caldav_secret_ref: Some("keyring:wardbox/fastmail".into()),
                ..AccountConfig::default()
            }],
            trusted_recipients: Vec::new(),
        };
        cfg.save_to_path(&path).unwrap();
        let loaded = WardboxConfig::load_from_path(&path).unwrap();
        assert_eq!(loaded, cfg);

        cfg.accounts[0].secret_ref = Some("raw-plaintext-password".into());
        assert!(cfg.save_to_path(&path).is_err());

        cfg.accounts[0].secret_ref = Some("fnox:WARDBOX_JMAP_TOKEN".into());
        cfg.accounts[0].oauth_refresh_token_ref = Some("plaintext-oauth-token".into());
        assert!(cfg.save_to_path(&path).is_err());
    }

    #[test]
    fn secret_ref_validation_and_tls_loopback_policy() {
        assert!(validate_secret_ref("fnox:WARDBOX_GMAIL_APP_PASSWORD").is_ok());
        assert!(validate_secret_ref("fnox:personal:WARDBOX_JMAP_TOKEN").is_ok());
        assert!(validate_secret_ref("env:WARDBOX_TOKEN").is_ok());
        assert!(validate_secret_ref("file:~/.config/wardbox/token").is_ok());
        assert!(validate_secret_ref("keyring:wardbox/work").is_ok());
        assert!(validate_secret_ref("keychain:wardbox/work").is_ok());

        assert!(validate_secret_ref("fnox:").is_err());
        assert!(validate_secret_ref("fnox:a:b:c").is_err());
        assert!(validate_secret_ref("fnox:bad key").is_err());
        assert!(validate_secret_ref("keyring:onlyservice").is_err());
        assert!(validate_secret_ref("keyring:/account").is_err());
        assert!(validate_secret_ref("plaintext").is_err());

        // Plaintext IMAP/SMTP is forbidden for remote hosts, allowed for loopback only.
        let mut remote = AccountConfig {
            id: "gmail".into(),
            email: "alice@gmail.com".into(),
            provider: "gmail".into(),
            imap_tls: Some(false),
            ..AccountConfig::default()
        };
        assert!(remote.validate().is_err());
        remote.imap_host = Some("127.0.0.1".into());
        assert!(remote.validate().is_ok());

        remote.smtp_tls = Some(false);
        assert!(remote.validate().is_err());
        remote.smtp_host = Some("localhost".into());
        assert!(remote.validate().is_ok());
    }

    #[test]
    fn fnox_toml_templates_cover_all_providers_and_keys() {
        for prov in ["keychain", "age", "1password", "bitwarden"] {
            let tpl = generate_fnox_toml_template(prov);
            assert!(tpl.contains("WARDBOX_IMAP_PASSWORD"));
            assert!(tpl.contains("WARDBOX_JMAP_TOKEN"));
            assert!(tpl.contains("WARDBOX_CALDAV_PASSWORD"));
            assert!(tpl.contains("WARDBOX_GOOGLE_CLIENT_ID"));
            assert!(tpl.contains("WARDBOX_GOOGLE_CLIENT_SECRET"));
            assert!(tpl.contains("WARDBOX_GOOGLE_REFRESH_TOKEN"));
            assert!(tpl.contains("WARDBOX_TURSO_AUTH_TOKEN"));
            assert!(tpl.contains("WARDBOX_TURSO_ENCRYPTION_KEY"));
            let parsed: toml::Value = toml::from_str(&tpl).expect("valid TOML");
            assert!(parsed.get("providers").is_some());
            assert!(parsed.get("secrets").is_some());
        }
    }

    #[test]
    fn resolve_file_secret_ref_trims_newlines() {
        use secrecy::ExposeSecret;

        let dir = tempfile::tempdir().unwrap();
        let secret_file = dir.path().join("token.txt");
        fs::write(&secret_file, "s3cr3t-value\r\n").unwrap();
        let secret = resolve_secret_ref(&format!("file:{}", secret_file.display())).unwrap();
        assert_eq!(secret.expose_secret(), "s3cr3t-value");
    }

    #[test]
    fn google_oauth_guide_mentions_in_production_and_casa() {
        let guide = byo_google_oauth_guide();
        assert!(guide.contains("In Production"));
        assert!(guide.contains("invalid_grant"));
        assert!(guide.contains("CASA Tier 2"));
    }

    #[test]
    fn calendar_feed_url_ssrf_and_scheme_hygiene() {
        assert_eq!(
            normalize_and_validate_calendar_url(
                "https://calendar.proton.me/api/calendar/v1/url/token/calendar.ics"
            )
            .unwrap(),
            "https://calendar.proton.me/api/calendar/v1/url/token/calendar.ics"
        );
        assert_eq!(
            normalize_and_validate_calendar_url("webcal://example.com/cal.ics").unwrap(),
            "https://example.com/cal.ics"
        );
        assert_eq!(
            normalize_and_validate_calendar_url("WEBCAL://example.com/team.ics").unwrap(),
            "https://example.com/team.ics"
        );
        assert!(validate_calendar_feed_url("http://127.0.0.1:8080/feed.ics").is_ok());
        assert!(validate_calendar_feed_url("http://localhost/feed.ics").is_ok());
        assert!(validate_calendar_feed_url("http://[::1]:8080/feed.ics").is_ok());
        assert!(validate_calendar_feed_url("http://bridge.localhost:9000/cal.ics").is_ok());
        assert!(validate_calendar_feed_url("https://127.0.0.1:8443/feed.ics").is_ok());
        assert!(validate_calendar_feed_url("https://[::1]:8443/feed.ics").is_ok());

        for bad in [
            "",
            "http://example.com/cal.ics",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/x",
            "https://[fe80::1]/cal.ics",
            "https://[fd00:ec2::254]/latest/meta-data",
            "https://[fc00::1]/cal.ics",
            "https://[fd12:3456:789a::1]/cal.ics",
            "https://[::ffff:169.254.169.254]/cal.ics",
            "https://[::ffff:127.0.0.1]/cal.ics",
            "https://[::ffff:127.0.0.2]:8443/cal.ics",
            "http://[::ffff:127.0.0.1]/cal.ics",
            "https://[::127.0.0.1]/cal.ics",
            "https://100.100.100.200/latest/meta-data",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://metadata.goog/computeMetadata/v1/",
            "https://0.0.0.0/x",
            "https://[::]/x",
            "file:///etc/passwd",
            "ftp://example.com/a.ics",
            "gopher://127.0.0.1:70/",
            "javascript:alert(1)",
            "https://example.com/cal.ics\r\nX-Injected: 1",
        ] {
            assert!(
                validate_calendar_feed_url(bad).is_err(),
                "expected calendar URL `{bad}` to be rejected"
            );
        }

        // caldav_url must also enforce SSRF and TLS-only validation in AccountConfig::validate()
        for bad_caldav in [
            "http://example.com/dav/",
            "http://169.254.169.254/latest/meta-data",
            "https://[fd00:ec2::254]/dav/",
            "https://[::ffff:127.0.0.1]/dav/",
            "file:///etc/passwd",
        ] {
            let acct = AccountConfig {
                id: "caldav-ssrf".into(),
                email: "alice@example.com".into(),
                caldav_url: Some(bad_caldav.into()),
                ..AccountConfig::default()
            };
            assert!(
                acct.validate().is_err(),
                "expected caldav_url `{bad_caldav}` to be rejected"
            );
        }
        let ok_caldav = AccountConfig {
            id: "caldav-ok".into(),
            email: "alice@example.com".into(),
            caldav_url: Some("https://caldav.icloud.com/".into()),
            ..AccountConfig::default()
        };
        assert!(ok_caldav.validate().is_ok());
        let ok_loopback_caldav = AccountConfig {
            id: "caldav-loopback".into(),
            email: "alice@example.com".into(),
            caldav_url: Some("http://127.0.0.1:8080/dav/".into()),
            ..AccountConfig::default()
        };
        assert!(ok_loopback_caldav.validate().is_ok());
    }

    #[test]
    fn microsoft_tenant_validation_and_urls() {
        assert_eq!(validate_microsoft_tenant("common").unwrap(), "common");
        assert_eq!(validate_microsoft_tenant("consumers").unwrap(), "consumers");
        assert_eq!(
            validate_microsoft_tenant("organizations").unwrap(),
            "organizations"
        );
        assert_eq!(
            validate_microsoft_tenant("12345678-1234-1234-1234-1234567890ab").unwrap(),
            "12345678-1234-1234-1234-1234567890ab"
        );
        assert_eq!(
            validate_microsoft_tenant("contoso.onmicrosoft.com").unwrap(),
            "contoso.onmicrosoft.com"
        );
        assert_eq!(
            microsoft_oauth_authorize_url("consumers").unwrap(),
            "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize"
        );
        assert_eq!(
            microsoft_oauth_token_url("common").unwrap(),
            "https://login.microsoftonline.com/common/oauth2/v2.0/token"
        );

        for bad in [
            "",
            "   ",
            "../evil",
            "common/../../x",
            "common?foo=bar",
            "common#frag",
            ".leading",
            "trailing.",
            "a..b",
            "bad tenant",
        ] {
            assert!(
                validate_microsoft_tenant(bad).is_err(),
                "expected tenant `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn account_config_universal_calendar_fields_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut cfg = WardboxConfig {
            default_ring: CapabilityRing::Read,
            data_dir: None,
            accounts: vec![AccountConfig {
                id: "universal".into(),
                email: "alice@outlook.com".into(),
                provider: "outlook".into(),
                ics_urls: vec![
                    "https://calendar.proton.me/api/calendar/v1/url/tok/calendar.ics".into(),
                    "webcal://example.com/team.ics".into(),
                ],
                oauth_access_token_ref: Some("env:WARDBOX_MS_ACCESS_TOKEN".into()),
                microsoft_graph_url: Some(
                    "https://graph.microsoft.com/v1.0/me/calendarView".into(),
                ),
                microsoft_tenant: Some("consumers".into()),
                apple_calendar: true,
                ..AccountConfig::default()
            }],
            trusted_recipients: Vec::new(),
        };
        cfg.save_to_path(&path).unwrap();
        let loaded = WardboxConfig::load_from_path(&path).unwrap();
        assert_eq!(loaded, cfg);
        assert_eq!(
            loaded.accounts[0].resolved_oauth_token_url().unwrap(),
            "https://login.microsoftonline.com/consumers/oauth2/v2.0/token"
        );

        // Plaintext oauth_access_token_ref must fail validation.
        cfg.accounts[0].oauth_access_token_ref = Some("raw-bearer-token".into());
        assert!(cfg.validate().is_err());
        cfg.accounts[0].oauth_access_token_ref = Some("env:WARDBOX_MS_ACCESS_TOKEN".into());

        // SSRF ics_urls and microsoft_graph_url must fail validation.
        cfg.accounts[0].ics_urls = vec!["http://169.254.169.254/latest/meta-data".into()];
        assert!(cfg.validate().is_err());
        cfg.accounts[0].ics_urls.clear();

        cfg.accounts[0].microsoft_graph_url = Some("file:///etc/passwd".into());
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn microsoft_oauth_guide_and_fnox_template() {
        let guide = byo_microsoft_oauth_guide();
        assert!(guide.contains("NEVER bundles a shared Microsoft"));
        assert!(guide.contains("Entra"));
        assert!(guide.contains("Calendars.ReadWrite"));
        assert!(guide.contains("offline_access"));
        assert!(guide.contains("http://127.0.0.1"));

        let tpl = generate_fnox_toml_template("keychain");
        assert!(tpl.contains("WARDBOX_MICROSOFT_CLIENT_ID"));
        assert!(tpl.contains("WARDBOX_MICROSOFT_CLIENT_SECRET"));
        assert!(tpl.contains("WARDBOX_MICROSOFT_REFRESH_TOKEN"));
    }

    #[test]
    fn config_roundtrips_trusted_recipients_and_defaults_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");

        // Legacy TOML without `trusted_recipients` defaults to empty vec.
        fs::write(&path, "default_ring = \"read\"\n").unwrap();
        let legacy = WardboxConfig::load_from_path(&path).unwrap();
        assert!(legacy.trusted_recipients.is_empty());

        // Valid entries round-trip and normalize cleanly.
        let cfg = WardboxConfig {
            default_ring: CapabilityRing::Read,
            data_dir: None,
            accounts: Vec::new(),
            trusted_recipients: vec![
                "Bob@Partner.DEV".into(),
                "@Company.COM".into(),
                "bob@partner.dev".into(),
            ],
        };
        cfg.save_to_path(&path).unwrap();
        let loaded = WardboxConfig::load_from_path(&path).unwrap();
        assert_eq!(loaded, cfg);
        assert_eq!(
            loaded.normalized_trusted_recipients(),
            vec!["bob@partner.dev".to_string(), "@company.com".to_string()]
        );

        // Malformed entries fail validation and load_from_path.
        for bad in ["*@company.com", "@", "bob@partner.dev, evil@x.io"] {
            fs::write(
                &path,
                format!("default_ring = \"read\"\ntrusted_recipients = [\"{bad}\"]\n"),
            )
            .unwrap();
            assert!(
                WardboxConfig::load_from_path(&path).is_err(),
                "expected malformed trusted_recipients entry `{bad}` to fail"
            );
        }
    }
}
