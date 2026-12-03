#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::policy::CapabilityRing;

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
        notes: "Uses OAuth2 XOAUTH2 for IMAP/SMTP. Windows TZIDs in incoming .ics invites are automatically normalized via CLDR.",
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
    /// Reference only (e.g. `env:WARDBOX_FASTMAIL_TOKEN` or `keychain:wardbox/work`).
    /// Never store raw plaintext passwords in config.toml.
    #[serde(default)]
    pub secret_ref: Option<String>,
    #[serde(default)]
    pub imap_host: Option<String>,
    #[serde(default)]
    pub imap_port: Option<u16>,
    #[serde(default)]
    pub jmap_url: Option<String>,
    #[serde(default)]
    pub caldav_url: Option<String>,
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerConfig,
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
        if let Some(secret_ref) = &self.secret_ref {
            validate_secret_ref(secret_ref)
                .with_context(|| format!("invalid secret_ref on account `{}`", self.id))?;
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

    pub fn resolve_secret(&self) -> Result<SecretString> {
        let Some(secret_ref) = &self.secret_ref else {
            bail!("account `{}` has no secret_ref configured", self.id);
        };
        resolve_secret_ref(secret_ref)
    }

    pub fn preset(&self) -> Option<&'static ProviderPreset> {
        provider_by_id(&self.provider).or_else(|| provider_for_email(&self.email))
    }
}

pub fn validate_secret_ref(secret_ref: &str) -> Result<()> {
    let trimmed = secret_ref.trim();
    if let Some(var) = trimmed.strip_prefix("env:") {
        if var.is_empty() || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            bail!("invalid env secret_ref `{trimmed}`");
        }
        return Ok(());
    }
    if let Some(key) = trimmed.strip_prefix("keychain:") {
        if key.is_empty() {
            bail!("empty keychain secret_ref");
        }
        return Ok(());
    }
    if let Some(path) = trimmed.strip_prefix("file:") {
        if path.is_empty() {
            bail!("empty file secret_ref");
        }
        return Ok(());
    }
    bail!(
        "refusing to store raw secret in config.toml; secret_ref must start with `env:`, `keychain:`, or `file:`"
    )
}

pub fn resolve_secret_ref(secret_ref: &str) -> Result<SecretString> {
    validate_secret_ref(secret_ref)?;
    if let Some(var) = secret_ref.trim().strip_prefix("env:") {
        let val = std::env::var(var)
            .with_context(|| format!("environment variable `{var}` is not set"))?;
        if val.is_empty() {
            bail!("environment variable `{var}` is empty");
        }
        return Ok(SecretString::from(val));
    }
    if let Some(path) = secret_ref.trim().strip_prefix("file:") {
        let val = fs::read_to_string(path)
            .with_context(|| format!("failed reading secret file `{path}`"))?;
        let trimmed = val.trim().to_string();
        if trimmed.is_empty() {
            bail!("secret file `{path}` is empty");
        }
        return Ok(SecretString::from(trimmed));
    }
    bail!("keychain secret lookup is not configured in headless mode; use `env:` or `file:`")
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WardboxConfig {
    #[serde(default = "default_ring")]
    pub default_ring: CapabilityRing,
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
    #[serde(default)]
    pub accounts: Vec<AccountConfig>,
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
        }
    }
}

impl WardboxConfig {
    pub fn validate(&self) -> Result<()> {
        for account in &self.accounts {
            account.validate()?;
        }
        Ok(())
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
                secret_ref: Some("env:WARDBOX_FASTMAIL_TOKEN".into()),
                imap_host: None,
                imap_port: None,
                jmap_url: None,
                caldav_url: None,
                circuit_breaker: CircuitBreakerConfig::default(),
            }],
        };
        cfg.save_to_path(&path).unwrap();
        let loaded = WardboxConfig::load_from_path(&path).unwrap();
        assert_eq!(loaded, cfg);

        cfg.accounts[0].secret_ref = Some("raw-plaintext-password".into());
        assert!(cfg.save_to_path(&path).is_err());
    }

    #[test]
    fn google_oauth_guide_mentions_in_production_and_casa() {
        let guide = byo_google_oauth_guide();
        assert!(guide.contains("In Production"));
        assert!(guide.contains("invalid_grant"));
        assert!(guide.contains("CASA Tier 2"));
    }
}
