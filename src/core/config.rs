use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::core::error::MxShieldError;
use crate::core::scoring::{Action, ForceActionRule};

/// Top-level configuration for an mxshield instance.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MxShieldConfig {
    pub server: ServerConfig,
    pub thresholds: ThresholdsConfig,
    pub bayes: BayesConfig,
    pub auth: AuthConfig,
    pub inspect: InspectConfig,
    pub clamav: ClamAvConfig,
    pub guard: GuardConfig,
    pub quarantine: QuarantineConfig,
    /// Per-symbol weight overrides (symbol name -> score delta).
    pub weights: HashMap<String, f64>,
    /// Policy force-action rules evaluated after all scoring rules.
    pub force_actions: Vec<ForceActionRule>,
    /// Per-user / per-domain spam settings and custom rules.
    pub settings: SettingsConfig,
}

impl MxShieldConfig {
    /// Parse configuration from a TOML string.
    pub fn from_toml_str(input: &str) -> Result<Self, MxShieldError> {
        let cfg: Self =
            toml::from_str(input).map_err(|err| MxShieldError::Config(err.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load configuration from a TOML file on disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, MxShieldError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Load config: explicit path, else `$MXSHIELD_CONFIG`, else
    /// `/etc/mxshield/mxshield.toml` when it exists (Docker image), else
    /// built-in defaults. Environment overrides are always applied last,
    /// so containers can be configured without mounting a file.
    pub fn load(explicit: Option<&Path>) -> Result<Self, MxShieldError> {
        let env_path = std::env::var_os("MXSHIELD_CONFIG").map(std::path::PathBuf::from);
        let docker_path = Path::new("/etc/mxshield/mxshield.toml");
        let mut cfg = if let Some(path) = explicit {
            Self::from_file(path)?
        } else if let Some(path) = env_path {
            Self::from_file(path)?
        } else if docker_path.exists() {
            Self::from_file(docker_path)?
        } else {
            Self::default()
        };
        cfg.apply_env_overrides()?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Apply `MXSHIELD_*` environment overrides (see README "Configuration").
    pub fn apply_env_overrides(&mut self) -> Result<(), MxShieldError> {
        self.apply_env_overrides_from(std::env::vars())
    }

    /// Testable core of [`Self::apply_env_overrides`].
    pub fn apply_env_overrides_from<I, K, V>(&mut self, vars: I) -> Result<(), MxShieldError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        fn bad(key: &str, val: &str) -> MxShieldError {
            MxShieldError::Config(format!("invalid value for {key}: {val:?}"))
        }
        for (k, v) in vars {
            let (key, val) = (k.as_ref(), v.as_ref().trim());
            if val.is_empty() {
                continue;
            }
            match key {
                "MXSHIELD_BIND" => self.server.bind = val.into(),
                "MXSHIELD_MILTER_BIND" => self.server.milter_bind = Some(val.into()),
                "MXSHIELD_HOSTNAME" => self.server.hostname = val.into(),
                "MXSHIELD_MAX_MESSAGE_BYTES" => {
                    self.server.max_message_bytes = val.parse().map_err(|_| bad(key, val))?;
                }
                "MXSHIELD_API_TOKEN" => self.server.api_token = Some(val.into()),
                "MXSHIELD_BAYES_PATH" => self.bayes.path = Some(val.into()),
                "MXSHIELD_BAYES_REDIS_URL" | "MXSHIELD_REDIS_URL" => {
                    self.bayes.redis_url = Some(val.into());
                }
                "MXSHIELD_CLAMAV_ENABLED" => {
                    self.clamav.enabled = parse_bool(val).ok_or_else(|| bad(key, val))?;
                }
                "MXSHIELD_CLAMAV_ADDRESS" => self.clamav.address = val.into(),
                "MXSHIELD_CLAMAV_FAIL_CLOSED" => {
                    self.clamav.fail_closed = parse_bool(val).ok_or_else(|| bad(key, val))?;
                }
                "MXSHIELD_QUARANTINE_DIR" => self.quarantine.dir = Some(val.into()),
                "MXSHIELD_QUARANTINE_ENABLED" => {
                    self.quarantine.enabled = parse_bool(val).ok_or_else(|| bad(key, val))?;
                }
                "MXSHIELD_REJECT_THRESHOLD" => {
                    self.thresholds.reject = val.parse().map_err(|_| bad(key, val))?;
                }
                "MXSHIELD_SETTINGS_PATH" => self.settings.path = Some(val.into()),
                "MXSHIELD_FUZZY_PATH" => self.bayes.fuzzy_path = Some(val.into()),
                "MXSHIELD_CLAMAV_TIMEOUT_MS" => {
                    self.clamav.timeout_ms = val.parse().map_err(|_| bad(key, val))?;
                }
                "MXSHIELD_GREYLIST_DELAY_SECS" => {
                    self.guard.greylist_delay_secs = val.parse().map_err(|_| bad(key, val))?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Validate that thresholds are monotonically non-decreasing.
    pub fn validate(&self) -> Result<(), MxShieldError> {
        let t = &self.thresholds;
        if !(t.add_header <= t.greylist
            && t.greylist <= t.soft_reject
            && t.soft_reject <= t.quarantine
            && t.quarantine <= t.reject)
        {
            return Err(MxShieldError::Config(
                "thresholds must satisfy add_header <= greylist <= soft_reject <= quarantine <= reject".into(),
            ));
        }
        for (scope, settings) in self
            .settings
            .users
            .iter()
            .chain(self.settings.domains.iter())
        {
            settings
                .validate(&self.thresholds)
                .map_err(|err| MxShieldError::Config(format!("settings[{scope}]: {err}")))?;
        }
        Ok(())
    }
}

/// HTTP server, Milter listener, and daemon settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub bind: String,
    pub milter_bind: Option<String>,
    pub milter_unix_socket: Option<String>,
    pub milter_io_timeout_secs: u64,
    pub hostname: String,
    pub max_message_bytes: usize,
    /// When set, learn/fuzzy/quarantine endpoints require
    /// `Authorization: Bearer <token>` (or `X-MxShield-Token`). Scan/health
    /// stay open for MTA integration; bind privately regardless.
    pub api_token: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:11333".into(),
            milter_bind: None,
            milter_unix_socket: None,
            milter_io_timeout_secs: 30,
            hostname: "mxshield.local".into(),
            max_message_bytes: 25 * 1024 * 1024,
            api_token: None,
        }
    }
}

/// Score thresholds mapping aggregate spam score to an Action.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ThresholdsConfig {
    pub add_header: f64,
    pub greylist: f64,
    pub soft_reject: f64,
    pub quarantine: f64,
    pub reject: f64,
}

impl Default for ThresholdsConfig {
    fn default() -> Self {
        Self {
            add_header: 4.0,
            greylist: 6.0,
            soft_reject: 10.0,
            quarantine: 13.0,
            reject: 15.0,
        }
    }
}

/// Statistical Bayesian classifier and `SimHash` fuzzy hashing settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BayesConfig {
    pub enabled: bool,
    pub min_learns: u64,
    pub spam_weight: f64,
    pub ham_weight: f64,
    pub redis_url: Option<String>,
    /// Persistent on-disk Bayes store (JSON, atomic rewrite on learn).
    /// Ignored when `redis_url` is set. Without either, Bayes is in-memory
    /// and training is lost on restart.
    pub path: Option<String>,
    pub key_prefix: String,
    pub fuzzy_enabled: bool,
    /// Persistent on-disk fuzzy hash store (JSON). Without it (and without
    /// `redis_url`) fuzzy hashes are in-memory and lost on restart.
    pub fuzzy_path: Option<String>,
    pub fuzzy_max_distance: u32,
    pub fuzzy_weight: f64,
    pub fuzzy_key_prefix: String,
    /// Automatically learn high-confidence spam and ham messages after scoring.
    pub autolearn_enabled: bool,
    pub autolearn_spam_threshold: f64,
    pub autolearn_ham_threshold: f64,
    /// Maximum fraction of one class allowed before autolearn pauses for that class (0.5..=1.0).
    pub autolearn_balance_ratio: f64,
    /// Token expiration TTL in seconds for bayes expiry sweeps.
    pub token_ttl_secs: u64,
    /// Maximum distinct tokens retained per scope during expiry sweeps.
    pub max_tokens_per_scope: usize,
}

impl Default for BayesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_learns: 10,
            spam_weight: 5.0,
            ham_weight: -3.0,
            redis_url: None,
            path: None,
            key_prefix: "mxshield:bayes".into(),
            fuzzy_enabled: true,
            fuzzy_path: None,
            fuzzy_max_distance: 8,
            fuzzy_weight: 6.0,
            fuzzy_key_prefix: "mxshield:fuzzy".into(),
            autolearn_enabled: false,
            autolearn_spam_threshold: 12.0,
            autolearn_ham_threshold: -0.5,
            autolearn_balance_ratio: 0.95,
            token_ttl_secs: 30 * 86_400,
            max_tokens_per_scope: 100_000,
        }
    }
}

/// Email authentication (SPF/DKIM/DMARC/ARC/BIMI) and DNSBL/URIBL settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    pub enabled: bool,
    pub check_spf: bool,
    pub check_dkim: bool,
    pub check_dmarc: bool,
    pub check_arc: bool,
    pub check_bimi: bool,
    /// Require an authority (VMC) URL in the BIMI record to pass.
    pub bimi_require_vmc: bool,
    pub dnsbl_zones: Vec<String>,
    pub dnsbl_weights: HashMap<String, f64>,
    pub surbl_zones: Vec<String>,
    pub uribl_weights: HashMap<String, f64>,
    pub dmarc_emit_rua_events: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_spf: true,
            check_dkim: true,
            check_dmarc: true,
            check_arc: true,
            check_bimi: true,
            bimi_require_vmc: false,
            dnsbl_zones: vec!["zen.spamhaus.org".into(), "bl.spamcop.net".into()],
            dnsbl_weights: HashMap::new(),
            surbl_zones: vec!["multi.surbl.org".into()],
            uribl_weights: HashMap::new(),
            dmarc_emit_rua_events: true,
        }
    }
}

/// Attachment, OOXML/OLE2 macro, PDF, RTF, and URL phishing inspection settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InspectConfig {
    pub enabled: bool,
    pub max_archive_entries: usize,
    pub max_compression_ratio: f64,
    pub max_uncompressed_bytes: u64,
    pub max_archive_depth: usize,
    pub reject_encrypted_archives: bool,
    pub check_phishing_urls: bool,
    pub check_pdf: bool,
    pub check_rtf: bool,
}

impl Default for InspectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_archive_entries: 500,
            max_compression_ratio: 100.0,
            max_uncompressed_bytes: 25 * 1024 * 1024,
            max_archive_depth: 3,
            reject_encrypted_archives: true,
            check_phishing_urls: true,
            check_pdf: true,
            check_rtf: true,
        }
    }
}

/// Optional `ClamAV` clamd TCP or Unix socket INSTREAM scanning settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClamAvConfig {
    pub enabled: bool,
    pub address: String,
    /// Optional Unix domain socket path (takes precedence over `address` when set).
    pub unix_socket: Option<String>,
    pub timeout_ms: u64,
    /// When true, clamd connection/scan errors emit `CLAMAV_SCAN_FAILED` (SoftReject) instead of failing open.
    pub fail_closed: bool,
}

impl Default for ClamAvConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            address: "127.0.0.1:3310".into(),
            unix_socket: None,
            timeout_ms: 5000,
            fail_closed: false,
        }
    }
}

/// Type of target matched by a dynamic multimap definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultimapKind {
    Ip,
    Domain,
    From,
    Rcpt,
    Header,
    SubjectContains,
}

/// Configuration for a reloadable multimap rule (file-backed or inline).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MultimapConfig {
    pub name: String,
    pub kind: MultimapKind,
    /// Header name when `kind == MultimapKind::Header`.
    pub header_name: Option<String>,
    /// Optional path on disk for hot-reloading entries.
    pub path: Option<String>,
    /// Optional inline entries (evaluated alongside file entries).
    pub entries: Vec<String>,
    pub symbol: String,
    pub score: f64,
    pub description: String,
}

impl Default for MultimapConfig {
    fn default() -> Self {
        Self {
            name: "custom_map".into(),
            kind: MultimapKind::Domain,
            header_name: None,
            path: None,
            entries: Vec::new(),
            symbol: "MULTIMAP_HIT".into(),
            score: 4.0,
            description: "Matched dynamic multimap entry".into(),
        }
    }
}

/// Greylisting, sliding-window rate limiting, reply-chain whitelisting, multimaps, and allow/block lists.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardConfig {
    pub enabled: bool,
    pub greylist_delay_secs: u64,
    pub greylist_expiry_secs: u64,
    pub greylist_auto_whitelist_after: u64,
    pub rate_limit_capacity: f64,
    pub rate_limit_refill_per_sec: f64,
    pub rate_limit_window_secs: u64,
    pub rate_limit_max_requests: u64,
    pub reply_whitelist_ttl_secs: u64,
    pub ip_prefix_v4: u8,
    pub ip_prefix_v6: u8,
    pub allow_ips: Vec<String>,
    pub allow_domains: Vec<String>,
    pub block_ips: Vec<String>,
    pub block_domains: Vec<String>,
    pub multimaps: Vec<MultimapConfig>,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            greylist_delay_secs: 300,
            greylist_expiry_secs: 86_400,
            greylist_auto_whitelist_after: 3,
            rate_limit_capacity: 30.0,
            rate_limit_refill_per_sec: 0.5,
            rate_limit_window_secs: 60,
            rate_limit_max_requests: 60,
            reply_whitelist_ttl_secs: 30 * 86_400,
            ip_prefix_v4: 24,
            ip_prefix_v6: 48,
            allow_ips: vec!["127.0.0.1".into(), "::1".into()],
            allow_domains: Vec::new(),
            block_ips: Vec::new(),
            block_domains: Vec::new(),
            multimaps: Vec::new(),
        }
    }
}

/// Held-message (quarantine) store settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QuarantineConfig {
    /// Store messages whose verdict action is `quarantine` for list/release.
    pub enabled: bool,
    /// Directory for persisted quarantine items (`<id>.eml` + `<id>.json`).
    /// Without it the store is in-memory only and empties on restart.
    pub dir: Option<String>,
    /// Oldest released/unreleased items are evicted beyond this count (0 = unlimited).
    pub max_items: usize,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            dir: None,
            max_items: 10_000,
        }
    }
}

/// Partial threshold override for one user/domain; unset fields inherit
/// the global `[thresholds]`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ThresholdsOverride {
    pub add_header: Option<f64>,
    pub greylist: Option<f64>,
    pub soft_reject: Option<f64>,
    pub quarantine: Option<f64>,
    pub reject: Option<f64>,
}

impl ThresholdsOverride {
    /// Merge this override over the global thresholds.
    pub fn merge(&self, base: &ThresholdsConfig) -> ThresholdsConfig {
        ThresholdsConfig {
            add_header: self.add_header.unwrap_or(base.add_header),
            greylist: self.greylist.unwrap_or(base.greylist),
            soft_reject: self.soft_reject.unwrap_or(base.soft_reject),
            quarantine: self.quarantine.unwrap_or(base.quarantine),
            reject: self.reject.unwrap_or(base.reject),
        }
    }
}

/// Message field a [`CustomRuleConfig`] matches against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomRuleField {
    Subject,
    Body,
    From,
    /// Any URL in the message.
    Url,
    /// A named header (`header` field of the rule).
    Header,
}

impl Default for CustomRuleField {
    fn default() -> Self {
        Self::Subject
    }
}

/// One per-user/domain custom spam rule: case-insensitive substring match
/// on a message field, contributing `score` (and optionally forcing an
/// action) when it matches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomRuleConfig {
    pub name: String,
    pub field: CustomRuleField,
    /// Header name when `field == Header`.
    pub header: Option<String>,
    pub contains: String,
    pub score: f64,
    /// When set, a match forces this action (still below GTUBE / DMARC
    /// p=reject / virus hard-reject policy).
    pub action: Option<Action>,
}

impl Default for CustomRuleConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            field: CustomRuleField::Subject,
            header: None,
            contains: String::new(),
            score: 5.0,
            action: None,
        }
    }
}

impl CustomRuleConfig {
    /// Symbol name emitted on a match: `CUSTOM_RULE_<NAME>`.
    pub fn symbol_name(&self) -> String {
        let mut out = String::from("CUSTOM_RULE_");
        for c in self.name.chars() {
            if c.is_ascii_alphanumeric() {
                out.push(c.to_ascii_uppercase());
            } else {
                out.push('_');
            }
        }
        out
    }

    fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("custom rule name must not be empty".into());
        }
        if self.contains.trim().is_empty() {
            return Err(format!(
                "custom rule {:?} contains must not be empty",
                self.name
            ));
        }
        if !self.score.is_finite() {
            return Err(format!("custom rule {:?} score must be finite", self.name));
        }
        if self.field == CustomRuleField::Header
            && self.header.as_deref().is_none_or(|h| h.trim().is_empty())
        {
            return Err(format!(
                "custom rule {:?} with field=header needs a header name",
                self.name
            ));
        }
        Ok(())
    }
}

/// Spam settings for one mailbox user or one recipient domain.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpamSettings {
    pub thresholds: Option<ThresholdsOverride>,
    /// Sender addresses always accepted for this user/domain.
    pub allow_senders: Vec<String>,
    /// Sender addresses always rejected for this user/domain.
    pub block_senders: Vec<String>,
    /// Sender domains (exact or parent domain) always accepted.
    pub allow_domains: Vec<String>,
    /// Sender domains (exact or parent domain) always rejected.
    pub block_domains: Vec<String>,
    pub custom_rules: Vec<CustomRuleConfig>,
    /// `Some(false)` disables greylisting for this user/domain.
    pub greylist_enabled: Option<bool>,
    /// `Some(false)` disables Bayes scoring for this user/domain.
    pub bayes_enabled: Option<bool>,
}

impl SpamSettings {
    /// Validate merged thresholds and custom rules.
    pub fn validate(&self, base: &ThresholdsConfig) -> Result<(), String> {
        if let Some(over) = &self.thresholds {
            let t = over.merge(base);
            let vals = [
                t.add_header,
                t.greylist,
                t.soft_reject,
                t.quarantine,
                t.reject,
            ];
            if vals.iter().any(|v| !v.is_finite())
                || !(t.add_header <= t.greylist
                    && t.greylist <= t.soft_reject
                    && t.soft_reject <= t.quarantine
                    && t.quarantine <= t.reject)
            {
                return Err(
                    "thresholds must satisfy add_header <= greylist <= soft_reject <= quarantine <= reject"
                        .into(),
                );
            }
        }
        for rule in &self.custom_rules {
            rule.validate()?;
        }
        Ok(())
    }
}

/// Per-user / per-domain spam settings (`[settings]` in TOML, or the
/// `/v1/settings` API). Keys are lowercased mailbox addresses / domains.
/// Resolution: exact user first, then the recipient domain.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SettingsConfig {
    /// JSON file the settings API persists to (atomic rewrite). When the
    /// file exists it is loaded over the TOML seed, so API edits survive
    /// restarts. Without it, API edits are in-memory only.
    pub path: Option<String>,
    pub users: HashMap<String, SpamSettings>,
    pub domains: HashMap<String, SpamSettings>,
}

impl SettingsConfig {
    /// Resolve settings for a scan: `user` (auth/mailbox identity) or the
    /// first recipient with an exact user entry wins; otherwise the first
    /// recipient domain with an entry. Returns `(scope, settings)` where
    /// scope is `user:<addr>` or `domain:<domain>`.
    pub fn resolve(
        &self,
        user: Option<&str>,
        recipients: &[String],
    ) -> Option<(String, SpamSettings)> {
        let mut candidates: Vec<String> = Vec::new();
        if let Some(u) = user.filter(|u| !u.trim().is_empty()) {
            candidates.push(u.trim().to_ascii_lowercase());
        }
        for rcpt in recipients {
            let addr = extract_addr(rcpt);
            if !addr.is_empty() && !candidates.contains(&addr) {
                candidates.push(addr);
            }
        }
        for addr in &candidates {
            if let Some(settings) = self.users.get(addr) {
                return Some((format!("user:{addr}"), settings.clone()));
            }
        }
        for addr in &candidates {
            if let Some(domain) = addr.rsplit_once('@').map(|(_, d)| d) {
                if let Some(settings) = self.domains.get(domain) {
                    return Some((format!("domain:{domain}"), settings.clone()));
                }
            }
        }
        None
    }
}

/// Extract a bare lowercased address from `Name <a@b>` or `a@b`.
pub fn extract_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    let inner = match (trimmed.find('<'), trimmed.rfind('>')) {
        (Some(open), Some(close)) if close > open => &trimmed[open + 1..close],
        _ => trimmed,
    };
    inner.trim().trim_matches('"').to_ascii_lowercase()
}

fn parse_bool(val: &str) -> Option<bool> {
    match val.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_overrides_apply_and_reject_bad_values() {
        let mut cfg = MxShieldConfig::default();
        cfg.apply_env_overrides_from([
            ("MXSHIELD_BIND", "0.0.0.0:11333"),
            ("MXSHIELD_CLAMAV_ENABLED", "true"),
            ("MXSHIELD_CLAMAV_ADDRESS", "clamav:3310"),
            ("MXSHIELD_BAYES_PATH", "/var/lib/mxshield/bayes.json"),
            ("MXSHIELD_QUARANTINE_DIR", "/var/lib/mxshield/quarantine"),
            ("MXSHIELD_BAYES_REDIS_URL", "redis://valkey:6379/0"),
            ("UNRELATED", "x"),
        ])
        .expect("overrides");
        assert_eq!(cfg.server.bind, "0.0.0.0:11333");
        assert!(cfg.clamav.enabled);
        assert_eq!(cfg.clamav.address, "clamav:3310");
        assert_eq!(
            cfg.bayes.path.as_deref(),
            Some("/var/lib/mxshield/bayes.json")
        );
        assert_eq!(
            cfg.quarantine.dir.as_deref(),
            Some("/var/lib/mxshield/quarantine")
        );
        assert!(cfg
            .apply_env_overrides_from([("MXSHIELD_CLAMAV_ENABLED", "maybe")])
            .is_err());
    }

    #[test]
    fn toml_settings_users_domains_and_custom_rules_parse() {
        let cfg = MxShieldConfig::from_toml_str(
            r#"
            [settings]
            path = "/data/settings.json"
            [settings.users."alice@example.com"]
            allow_senders = ["friend@corp.org"]
            greylist_enabled = false
            [settings.users."alice@example.com".thresholds]
            reject = 10.0
            quarantine = 9.0
            soft_reject = 8.0
            greylist = 7.0
            add_header = 6.0
            [[settings.users."alice@example.com".custom_rules]]
            name = "wire"
            field = "subject"
            contains = "wire transfer"
            score = 7.0
            action = "quarantine"
            [settings.domains."example.com"]
            block_domains = ["spam.example"]
            "#,
        )
        .expect("toml settings");
        let alice = &cfg.settings.users["alice@example.com"];
        assert_eq!(alice.custom_rules[0].symbol_name(), "CUSTOM_RULE_WIRE");
        assert_eq!(alice.greylist_enabled, Some(false));
        assert_eq!(
            cfg.settings.domains["example.com"].block_domains,
            vec!["spam.example".to_string()]
        );
        // A non-monotonic merged threshold set is a config error.
        assert!(MxShieldConfig::from_toml_str(
            "[settings.users.\"a@b.example\".thresholds]\nreject = 1.0\n"
        )
        .is_err());
    }

    #[test]
    fn toml_quarantine_and_bayes_path_parse() {
        let cfg = MxShieldConfig::from_toml_str(
            "[bayes]\npath = \"/data/bayes.json\"\n[quarantine]\ndir = \"/data/q\"\nmax_items = 5\n",
        )
        .expect("toml");
        assert_eq!(cfg.bayes.path.as_deref(), Some("/data/bayes.json"));
        assert_eq!(cfg.quarantine.max_items, 5);
    }
}
