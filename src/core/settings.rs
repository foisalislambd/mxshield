//! Per-user / per-domain spam settings store and enforcement rule.
//!
//! Settings come from `[settings]` in TOML and/or the `/v1/settings` API.
//! API edits apply to scans immediately and persist to `settings.path`
//! (JSON, atomic rewrite) when configured. Enforcement happens in scan:
//! allow/block sender lists and custom rules emit symbols here, while the
//! scoring engine applies per-scope thresholds and greylist/Bayes opt-outs.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;

use crate::core::config::{extract_addr, CustomRuleField, SettingsConfig, SpamSettings};
use crate::core::mime::extract_email_domain;
use crate::core::{MxShieldError, Rule, ScanContext, SymbolHit};

/// Thread-safe settings store shared by the scan engine and the API.
#[derive(Debug)]
pub struct SettingsStore {
    inner: RwLock<SettingsConfig>,
    path: Option<PathBuf>,
}

impl SettingsStore {
    /// Open the store from config, loading the persisted JSON file over
    /// the TOML seed when it exists.
    pub fn new(config: SettingsConfig) -> Result<Self, MxShieldError> {
        let path = config.path.clone().map(PathBuf::from);
        let mut merged = config;
        if let Some(path) = &path {
            if path.exists() {
                let raw = std::fs::read_to_string(path)?;
                let loaded: SettingsConfig = serde_json::from_str(&raw).map_err(|err| {
                    MxShieldError::Store(format!("corrupt settings file {}: {err}", path.display()))
                })?;
                // Persisted API state wins per key; TOML seeds the rest.
                for (k, v) in loaded.users {
                    merged.users.insert(k.to_ascii_lowercase(), v);
                }
                for (k, v) in loaded.domains {
                    merged.domains.insert(k.to_ascii_lowercase(), v);
                }
            } else if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
        }
        // Normalize TOML keys once so lookups are exact.
        merged.users = merged
            .users
            .into_iter()
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v))
            .collect();
        merged.domains = merged
            .domains
            .into_iter()
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v))
            .collect();
        Ok(Self {
            inner: RwLock::new(merged),
            path,
        })
    }

    fn read(&self) -> Result<std::sync::RwLockReadGuard<'_, SettingsConfig>, MxShieldError> {
        self.inner
            .read()
            .map_err(|_| MxShieldError::Store("settings lock poisoned".into()))
    }

    /// Snapshot of all settings (API list view).
    pub fn snapshot(&self) -> SettingsConfig {
        self.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Resolve settings for one scan (see [`SettingsConfig::resolve`]).
    pub fn resolve(
        &self,
        user: Option<&str>,
        recipients: &[String],
    ) -> Option<(String, SpamSettings)> {
        self.read().ok()?.resolve(user, recipients)
    }

    /// One user entry, if present.
    pub fn get_user(&self, user: &str) -> Option<SpamSettings> {
        self.read()
            .ok()?
            .users
            .get(&user.trim().to_ascii_lowercase())
            .cloned()
    }

    /// One domain entry, if present.
    pub fn get_domain(&self, domain: &str) -> Option<SpamSettings> {
        self.read()
            .ok()?
            .domains
            .get(&domain.trim().to_ascii_lowercase())
            .cloned()
    }

    /// Insert/replace a user entry and persist.
    pub fn put_user(&self, user: &str, settings: SpamSettings) -> Result<(), MxShieldError> {
        self.mutate(|cfg| {
            cfg.users.insert(user.trim().to_ascii_lowercase(), settings);
        })
    }

    /// Insert/replace a domain entry and persist.
    pub fn put_domain(&self, domain: &str, settings: SpamSettings) -> Result<(), MxShieldError> {
        self.mutate(|cfg| {
            cfg.domains
                .insert(domain.trim().to_ascii_lowercase(), settings);
        })
    }

    /// Remove a user entry; false when it did not exist.
    pub fn delete_user(&self, user: &str) -> Result<bool, MxShieldError> {
        let key = user.trim().to_ascii_lowercase();
        let existed = self.get_user(&key).is_some();
        if existed {
            self.mutate(|cfg| {
                cfg.users.remove(&key);
            })?;
        }
        Ok(existed)
    }

    /// Remove a domain entry; false when it did not exist.
    pub fn delete_domain(&self, domain: &str) -> Result<bool, MxShieldError> {
        let key = domain.trim().to_ascii_lowercase();
        let existed = self.get_domain(&key).is_some();
        if existed {
            self.mutate(|cfg| {
                cfg.domains.remove(&key);
            })?;
        }
        Ok(existed)
    }

    fn mutate(&self, f: impl FnOnce(&mut SettingsConfig)) -> Result<(), MxShieldError> {
        let snapshot = {
            let mut guard = self
                .inner
                .write()
                .map_err(|_| MxShieldError::Store("settings lock poisoned".into()))?;
            f(&mut guard);
            guard.clone()
        };
        if let Some(path) = &self.path {
            let raw = serde_json::to_string_pretty(&snapshot)
                .map_err(|err| MxShieldError::Store(err.to_string()))?;
            let tmp = path.with_extension("json.tmp");
            std::fs::write(&tmp, raw)?;
            std::fs::rename(&tmp, path)?;
        }
        Ok(())
    }
}

fn domain_listed(list: &[String], domain: &str) -> bool {
    let dom = domain.to_ascii_lowercase();
    list.iter().any(|entry| {
        let entry = entry.trim().trim_start_matches('.').to_ascii_lowercase();
        dom == entry || dom.ends_with(&format!(".{entry}"))
    })
}

/// Rule enforcing per-user/domain allow/block lists and custom rules.
#[derive(Debug)]
pub struct UserSettingsRule {
    store: Arc<SettingsStore>,
}

impl UserSettingsRule {
    /// Construct from the shared settings store.
    pub fn new(store: Arc<SettingsStore>) -> Self {
        Self { store }
    }
}

#[async_trait]
impl Rule for UserSettingsRule {
    fn name(&self) -> &'static str {
        "user_settings"
    }

    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        let recipients = if ctx.envelope_to.is_empty() {
            &ctx.message.to
        } else {
            &ctx.envelope_to
        };
        let Some((scope, settings)) = self.store.resolve(ctx.user.as_deref(), recipients) else {
            return Ok(Vec::new());
        };

        let sender = ctx
            .envelope_from
            .as_deref()
            .or(ctx.message.from.as_deref())
            .map(extract_addr)
            .unwrap_or_default();
        let sender_domain = ctx
            .sender_domain()
            .or_else(|| extract_email_domain(&sender))
            .unwrap_or_default();

        // Block wins over allow within one scope (explicit deny first).
        if settings
            .block_senders
            .iter()
            .any(|s| extract_addr(s) == sender && !sender.is_empty())
            || (!sender_domain.is_empty() && domain_listed(&settings.block_domains, &sender_domain))
        {
            return Ok(vec![SymbolHit::new(
                "USER_BLOCKLIST",
                20.0,
                format!("Sender blocked by {scope} spam settings"),
            )
            .with_option(scope)]);
        }
        if settings
            .allow_senders
            .iter()
            .any(|s| extract_addr(s) == sender && !sender.is_empty())
            || (!sender_domain.is_empty() && domain_listed(&settings.allow_domains, &sender_domain))
        {
            return Ok(vec![SymbolHit::new(
                "USER_ALLOWLIST",
                -10.0,
                format!("Sender allowed by {scope} spam settings"),
            )
            .with_option(scope)]);
        }

        let mut hits = Vec::new();
        for rule in &settings.custom_rules {
            let needle = rule.contains.to_ascii_lowercase();
            let matched = match rule.field {
                CustomRuleField::Subject => ctx
                    .message
                    .subject
                    .as_deref()
                    .is_some_and(|v| v.to_ascii_lowercase().contains(&needle)),
                CustomRuleField::Body => ctx
                    .message
                    .combined_text()
                    .to_ascii_lowercase()
                    .contains(&needle),
                CustomRuleField::From => sender.contains(&needle),
                CustomRuleField::Url => ctx
                    .message
                    .urls
                    .iter()
                    .any(|u| u.to_ascii_lowercase().contains(&needle)),
                CustomRuleField::Header => rule.header.as_deref().is_some_and(|name| {
                    ctx.message
                        .headers_named(name)
                        .iter()
                        .any(|v| v.to_ascii_lowercase().contains(&needle))
                }),
            };
            if matched {
                let mut hit = SymbolHit::new(
                    rule.symbol_name(),
                    rule.score,
                    format!("Custom rule {:?} matched ({scope})", rule.name),
                )
                .with_option(scope.clone());
                if let Some(action) = rule.action {
                    hit = hit.with_option(format!("force_action:{}", action.as_str()));
                }
                hits.push(hit);
            }
        }
        Ok(hits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::{CustomRuleConfig, ThresholdsOverride};
    use crate::core::Action;

    fn settings_with_rule() -> SpamSettings {
        SpamSettings {
            thresholds: Some(ThresholdsOverride {
                reject: Some(3.0),
                quarantine: Some(2.5),
                soft_reject: Some(2.0),
                greylist: Some(1.5),
                add_header: Some(1.0),
            }),
            custom_rules: vec![CustomRuleConfig {
                name: "invoice scam".into(),
                field: CustomRuleField::Subject,
                contains: "wire transfer".into(),
                score: 7.0,
                action: Some(Action::Quarantine),
                ..CustomRuleConfig::default()
            }],
            ..SpamSettings::default()
        }
    }

    #[test]
    fn resolve_prefers_user_then_domain() {
        let mut cfg = SettingsConfig::default();
        cfg.domains.insert("me.org".into(), SpamSettings::default());
        cfg.users
            .insert("alice@me.org".into(), settings_with_rule());
        let (scope, _) = cfg
            .resolve(None, &["Alice <alice@me.org>".into()])
            .expect("user");
        assert_eq!(scope, "user:alice@me.org");
        let (scope, _) = cfg.resolve(None, &["bob@me.org".into()]).expect("domain");
        assert_eq!(scope, "domain:me.org");
        assert!(cfg.resolve(None, &["x@other.org".into()]).is_none());
    }

    #[tokio::test]
    async fn rule_enforces_block_allow_and_custom_rules() {
        let store = Arc::new(SettingsStore::new(SettingsConfig::default()).expect("store"));
        let mut s = settings_with_rule();
        s.block_domains = vec!["evil.example".into()];
        s.allow_senders = vec!["friend@corp.org".into()];
        store.put_user("alice@me.org", s).expect("put");
        let rule = UserSettingsRule::new(store);

        let mk = |from: &str, subject: &str| {
            let raw =
                format!("From: {from}\r\nTo: alice@me.org\r\nSubject: {subject}\r\n\r\nbody\r\n");
            let mut ctx = ScanContext::from_raw(raw.into_bytes()).expect("ctx");
            ctx.envelope_from = Some(from.into());
            ctx.envelope_to = vec!["alice@me.org".into()];
            ctx
        };

        let hits = rule
            .evaluate(&mk("x@sub.evil.example", "hi"))
            .await
            .expect("eval");
        assert_eq!(hits[0].name, "USER_BLOCKLIST");

        let hits = rule
            .evaluate(&mk("friend@corp.org", "Wire Transfer now"))
            .await
            .expect("eval");
        assert_eq!(hits[0].name, "USER_ALLOWLIST");

        let hits = rule
            .evaluate(&mk("stranger@corp.org", "Wire Transfer now"))
            .await
            .expect("eval");
        assert_eq!(hits[0].name, "CUSTOM_RULE_INVOICE_SCAM");
        assert!(hits[0]
            .options
            .iter()
            .any(|o| o == "force_action:quarantine"));
    }

    #[test]
    fn store_persists_to_file_and_reloads() {
        let dir = std::env::temp_dir().join(format!("mxshield-settings-{}", std::process::id()));
        let path = dir.join("settings.json");
        let cfg = SettingsConfig {
            path: Some(path.to_string_lossy().into_owned()),
            ..SettingsConfig::default()
        };
        let store = SettingsStore::new(cfg.clone()).expect("store");
        store
            .put_domain("me.org", settings_with_rule())
            .expect("put");
        let reopened = SettingsStore::new(cfg).expect("reopen");
        assert!(reopened.get_domain("ME.org").is_some());
        assert!(reopened.delete_domain("me.org").expect("delete"));
        assert!(reopened.get_domain("me.org").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}
