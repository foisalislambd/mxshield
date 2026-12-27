use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::core::config::ThresholdsConfig;
use crate::core::error::MxShieldError;
use crate::core::mime::ParsedMessage;

/// Recommended disposition returned by `ScoringEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Deliver message normally.
    Accept,
    /// Deliver message with spam warning headers attached.
    AddHeader,
    /// Temporarily defer unknown sender triplet (4xx).
    Greylist,
    /// Temporarily reject message (4xx).
    SoftReject,
    /// Hold message in MTA quarantine queue (Milter SMFIR_QUARANTINE).
    Quarantine,
    /// Permanently reject message (5xx).
    Reject,
}

impl Action {
    /// Short human-readable label for headers.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::AddHeader => "add_header",
            Self::Greylist => "greylist",
            Self::SoftReject => "soft_reject",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }

    /// Rspamd `/checkv2` compatible action string.
    pub fn as_rspamd_str(self) -> &'static str {
        match self {
            Self::Accept => "no action",
            Self::AddHeader => "add header",
            Self::Greylist => "greylist",
            Self::SoftReject => "soft reject",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }
}

/// Header mutation instruction emitted by the scoring engine for Milter / MTA consumers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HeaderChange {
    Add {
        name: String,
        value: String,
    },
    Change {
        index: u32,
        name: String,
        value: String,
    },
    Delete {
        index: u32,
        name: String,
    },
}

/// Declarative force-action policy rule modeled on Rspamd `force_actions.lua`.
///
/// `expression` supports boolean operators `&&` / `AND`, `||` / `OR`, `!` / `NOT`,
/// and parentheses over symbol names (e.g. `"DMARC_FAIL && (SPF_FAIL || DKIM_FAIL)"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForceActionRule {
    pub name: String,
    pub expression: String,
    pub action: Action,
    #[serde(default)]
    pub priority: u8,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub header_changes: Vec<HeaderChange>,
}

/// Evaluate a boolean symbol expression (`&&`/`AND`, `||`/`OR`, `!`/`NOT`, `(...)`).
#[allow(clippy::implicit_hasher)]
pub fn evaluate_symbol_expression(expr: &str, active_symbols: &HashSet<&str>) -> bool {
    let tokens = tokenize_expr(expr);
    if tokens.is_empty() {
        return false;
    }
    let mut pos = 0usize;
    parse_or(&tokens, &mut pos, active_symbols)
}

#[derive(Debug, PartialEq, Eq)]
enum ExprTok {
    Ident(String),
    And,
    Or,
    Not,
    LParen,
    RParen,
}

fn tokenize_expr(input: &str) -> Vec<ExprTok> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                out.push(ExprTok::LParen);
                i += 1;
            }
            b')' => {
                out.push(ExprTok::RParen);
                i += 1;
            }
            b'!' => {
                out.push(ExprTok::Not);
                i += 1;
            }
            b'&' if bytes.get(i + 1) == Some(&b'&') => {
                out.push(ExprTok::And);
                i += 2;
            }
            b'&' => {
                out.push(ExprTok::And);
                i += 1;
            }
            b'|' if bytes.get(i + 1) == Some(&b'|') => {
                out.push(ExprTok::Or);
                i += 2;
            }
            b'|' => {
                out.push(ExprTok::Or);
                i += 1;
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'(' | b')' | b'!' | b'&' | b'|')
                {
                    i += 1;
                }
                let word = &input[start..i];
                if word.eq_ignore_ascii_case("AND") {
                    out.push(ExprTok::And);
                } else if word.eq_ignore_ascii_case("OR") {
                    out.push(ExprTok::Or);
                } else if word.eq_ignore_ascii_case("NOT") {
                    out.push(ExprTok::Not);
                } else {
                    out.push(ExprTok::Ident(word.to_string()));
                }
            }
        }
    }
    out
}

fn parse_or(tokens: &[ExprTok], pos: &mut usize, syms: &HashSet<&str>) -> bool {
    let mut lhs = parse_and(tokens, pos, syms);
    while matches!(tokens.get(*pos), Some(ExprTok::Or)) {
        *pos += 1;
        let rhs = parse_and(tokens, pos, syms);
        lhs = lhs || rhs;
    }
    lhs
}

fn parse_and(tokens: &[ExprTok], pos: &mut usize, syms: &HashSet<&str>) -> bool {
    let mut lhs = parse_not(tokens, pos, syms);
    while matches!(tokens.get(*pos), Some(ExprTok::And)) {
        *pos += 1;
        let rhs = parse_not(tokens, pos, syms);
        lhs = lhs && rhs;
    }
    lhs
}

fn parse_not(tokens: &[ExprTok], pos: &mut usize, syms: &HashSet<&str>) -> bool {
    if matches!(tokens.get(*pos), Some(ExprTok::Not)) {
        *pos += 1;
        return !parse_not(tokens, pos, syms);
    }
    parse_primary(tokens, pos, syms)
}

fn parse_primary(tokens: &[ExprTok], pos: &mut usize, syms: &HashSet<&str>) -> bool {
    match tokens.get(*pos) {
        Some(ExprTok::LParen) => {
            *pos += 1;
            let val = parse_or(tokens, pos, syms);
            if matches!(tokens.get(*pos), Some(ExprTok::RParen)) {
                *pos += 1;
            }
            val
        }
        Some(ExprTok::Ident(name)) => {
            *pos += 1;
            syms.contains(name.as_str())
        }
        _ => false,
    }
}

/// A single rule match contributing a weight to the total message score.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SymbolHit {
    pub name: String,
    pub score: f64,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
}

impl SymbolHit {
    /// Create a new symbol hit.
    pub fn new(name: impl Into<String>, score: f64, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            score,
            description: description.into(),
            options: Vec::new(),
        }
    }

    /// Attach contextual options (e.g. matched domain or filename).
    #[must_use]
    pub fn with_option(mut self, opt: impl Into<String>) -> Self {
        self.options.push(opt.into());
        self
    }
}

/// Envelope and message context passed to every Rule.
#[derive(Debug, Clone)]
pub struct ScanContext {
    pub raw_message: Vec<u8>,
    pub message: ParsedMessage,
    pub client_ip: Option<IpAddr>,
    pub helo: Option<String>,
    pub envelope_from: Option<String>,
    pub envelope_to: Vec<String>,
    pub authenticated: bool,
    pub hostname: String,
    /// Optional mailbox user identifier for per-user Bayes learning/classification.
    pub user: Option<String>,
}

impl ScanContext {
    /// Build a `ScanContext` by parsing a raw RFC 5322 message.
    pub fn from_raw(raw_message: Vec<u8>) -> Result<Self, MxShieldError> {
        let message = ParsedMessage::parse(&raw_message)?;
        Ok(Self {
            raw_message,
            message,
            client_ip: None,
            helo: None,
            envelope_from: None,
            envelope_to: Vec::new(),
            authenticated: false,
            hostname: "mxshield.local".into(),
            user: None,
        })
    }

    /// Effective sender domain (envelope MAIL FROM preferred, falling back to From header).
    pub fn sender_domain(&self) -> Option<String> {
        self.envelope_from
            .as_deref()
            .and_then(crate::core::mime::extract_email_domain)
            .or_else(|| self.message.from_domain())
    }
}

/// Final verdict produced by `ScoringEngine::scan`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanVerdict {
    pub score: f64,
    pub action: Action,
    pub symbols: Vec<SymbolHit>,
    pub headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_changes: Vec<HeaderChange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_message: Option<String>,
    /// Human-readable reason for the action (mxwire/mailox contract field).
    #[serde(default)]
    pub reason: String,
    /// Suggested SMTP reply code for reject/soft-reject/greylist actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_code: Option<u16>,
    /// Header an MTA should add for `add_header` (and may add otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_value: Option<String>,
    /// Per-user/domain settings scope applied to this scan, when any
    /// (`user:<addr>` or `domain:<domain>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_scope: Option<String>,
    /// Set by the HTTP server when a quarantined message was stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_id: Option<String>,
    pub duration_ms: u64,
}

/// Pluggable async rule evaluated during a message scan.
#[async_trait]
pub trait Rule: Send + Sync {
    /// Unique identifier for logging and diagnostics.
    fn name(&self) -> &str;

    /// Evaluate the rule against the current `ScanContext`.
    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError>;
}

/// Orchestrates all registered rules, aggregates scores, evaluates force-actions, and produces a `ScanVerdict`.
pub struct ScoringEngine {
    thresholds: ThresholdsConfig,
    weight_overrides: HashMap<String, f64>,
    force_actions: Vec<ForceActionRule>,
    rules: Vec<Arc<dyn Rule>>,
    settings: Option<Arc<crate::core::settings::SettingsStore>>,
}

impl std::fmt::Debug for ScoringEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScoringEngine")
            .field("thresholds", &self.thresholds)
            .field("weight_overrides", &self.weight_overrides)
            .field("force_actions", &self.force_actions)
            .field("rule_count", &self.rules.len())
            .field("settings", &self.settings.is_some())
            .finish()
    }
}

impl ScoringEngine {
    /// Create a new scoring engine with the given thresholds and optional weight overrides.
    pub fn new(thresholds: ThresholdsConfig, weight_overrides: HashMap<String, f64>) -> Self {
        Self {
            thresholds,
            weight_overrides,
            force_actions: Vec::new(),
            rules: Vec::new(),
            settings: None,
        }
    }

    /// Attach force-action rules evaluated in descending priority order.
    #[must_use]
    pub fn with_force_actions(mut self, mut rules: Vec<ForceActionRule>) -> Self {
        rules.sort_by_key(|a| std::cmp::Reverse(a.priority));
        self.force_actions = rules;
        self
    }

    /// Add a single force-action rule.
    pub fn add_force_action(&mut self, rule: ForceActionRule) {
        self.force_actions.push(rule);
        self.force_actions
            .sort_by_key(|a| std::cmp::Reverse(a.priority));
    }

    /// Attach the per-user/domain settings store: scans resolve the
    /// recipient scope and apply its thresholds and greylist/Bayes
    /// opt-outs on top of the global configuration.
    #[must_use]
    pub fn with_settings(mut self, settings: Arc<crate::core::settings::SettingsStore>) -> Self {
        self.settings = Some(settings);
        self
    }

    /// Register a rule in the pipeline.
    pub fn add_rule(&mut self, rule: Arc<dyn Rule>) {
        self.rules.push(rule);
    }

    /// Number of registered rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Return configured score thresholds.
    pub fn thresholds(&self) -> &ThresholdsConfig {
        &self.thresholds
    }

    /// Return configured per-symbol weight overrides.
    pub fn weight_overrides(&self) -> &HashMap<String, f64> {
        &self.weight_overrides
    }

    /// Run all registered rules against ctx and return a `ScanVerdict`.
    pub async fn scan(&self, ctx: &ScanContext) -> Result<ScanVerdict, MxShieldError> {
        let started = Instant::now();
        let mut symbols = Vec::new();
        let mut total_score = 0.0_f64;

        for rule in &self.rules {
            match rule.evaluate(ctx).await {
                Ok(hits) => {
                    for mut hit in hits {
                        if let Some(&override_weight) = self.weight_overrides.get(&hit.name) {
                            hit.score = override_weight;
                        }
                        total_score += hit.score;
                        symbols.push(hit);
                    }
                }
                Err(err) => {
                    tracing::warn!(rule = rule.name(), error = %err, "rule evaluation failed");
                }
            }
        }

        // Per-user/domain settings: opt-outs drop their symbols before
        // scoring; thresholds override the global cut-offs for this scan.
        let recipients = if ctx.envelope_to.is_empty() {
            &ctx.message.to
        } else {
            &ctx.envelope_to
        };
        let resolved = self
            .settings
            .as_ref()
            .and_then(|store| store.resolve(ctx.user.as_deref(), recipients));
        let (settings_scope, effective_thresholds) = match &resolved {
            Some((scope, settings)) => {
                let drop_greylist = settings.greylist_enabled == Some(false);
                let drop_bayes = settings.bayes_enabled == Some(false);
                if drop_greylist || drop_bayes {
                    symbols.retain(|hit| {
                        !(drop_greylist && hit.name == "GUARD_GREYLIST_DEFER")
                            && !(drop_bayes
                                && (hit.name == "BAYES_SPAM" || hit.name == "BAYES_HAM"))
                    });
                    total_score = symbols.iter().map(|h| h.score).sum();
                }
                let thresholds = settings
                    .thresholds
                    .as_ref()
                    .map_or_else(|| self.thresholds.clone(), |o| o.merge(&self.thresholds));
                (Some(scope.clone()), thresholds)
            }
            None => (None, self.thresholds.clone()),
        };

        total_score = (total_score * 100.0).round() / 100.0;
        let (action, action_message, header_changes) =
            self.resolve_action(total_score, &symbols, &effective_thresholds);
        let quarantine_reason = if action == Action::Quarantine {
            Some(
                action_message
                    .clone()
                    .unwrap_or_else(|| format!("Quarantined by mxshield (score {total_score:.2})")),
            )
        } else {
            None
        };
        let headers = format_verdict_headers(ctx, total_score, action, &symbols);
        let duration_ms = started.elapsed().as_millis() as u64;
        let reason = action_message
            .clone()
            .or_else(|| quarantine_reason.clone())
            .unwrap_or_else(|| match action {
                Action::Accept => "Accepted".into(),
                Action::AddHeader => format!("Spam score {total_score:.2}"),
                Action::Greylist => "Greylisted, retry later".into(),
                Action::SoftReject => "Temporarily rejected by anti-spam policy".into(),
                Action::Quarantine => format!("Quarantined by mxshield (score {total_score:.2})"),
                Action::Reject => "Message rejected by anti-spam policy".into(),
            });
        let smtp_code = match action {
            Action::Reject => Some(550),
            Action::SoftReject | Action::Greylist => Some(451),
            _ => None,
        };
        let (header_name, header_value) = headers
            .iter()
            .find(|(k, _)| k == "X-MxShield-Status")
            .map(|(k, v)| (Some(k.clone()), Some(v.clone())))
            .unwrap_or_default();

        Ok(ScanVerdict {
            score: total_score,
            action,
            symbols,
            headers,
            header_changes,
            quarantine_reason,
            action_message,
            reason,
            smtp_code,
            header_name,
            header_value,
            quarantine_id: None,
            settings_scope,
            duration_ms,
        })
    }

    fn resolve_action(
        &self,
        score: f64,
        symbols: &[SymbolHit],
        thresholds: &ThresholdsConfig,
    ) -> (Action, Option<String>, Vec<HeaderChange>) {
        let active: HashSet<&str> = symbols.iter().map(|s| s.name.as_str()).collect();

        // 1. Evaluate explicit force_actions rules in descending priority order.
        for fa in &self.force_actions {
            if evaluate_symbol_expression(&fa.expression, &active) {
                return (fa.action, fa.message.clone(), fa.header_changes.clone());
            }
        }

        // 2. Built-in hard policy overrides. GTUBE (pipeline test), a DMARC
        // p=reject failure, blocklist and virus hits reject regardless of
        // score and are NOT bypassed by the guard allowlist (a localhost
        // GTUBE/DMARC test through mxwire must still be rejected).
        if active.contains("GTUBE") {
            return (
                Action::Reject,
                Some("GTUBE anti-spam test pattern".into()),
                Vec::new(),
            );
        }
        if active.contains("DMARC_POLICY_REJECT") {
            return (
                Action::Reject,
                Some("Rejected by DMARC policy (p=reject)".into()),
                Vec::new(),
            );
        }
        if active.contains("GUARD_BLOCKLIST")
            || active.contains("USER_BLOCKLIST")
            || active.contains("CLAMAV_VIRUS")
        {
            return (Action::Reject, None, Vec::new());
        }
        if active.contains("GUARD_ALLOWLIST") || active.contains("USER_ALLOWLIST") {
            return (Action::Accept, None, Vec::new());
        }
        if active.contains("GUARD_RATE_LIMITED") || active.contains("CLAMAV_SCAN_FAILED") {
            return (Action::SoftReject, None, Vec::new());
        }
        // Per-user/domain custom rules may force an action; the most
        // severe forced action wins. Hard policy above (GTUBE, DMARC
        // p=reject, blocklist, virus) still outranks them.
        let mut forced: Option<Action> = None;
        for hit in symbols {
            for opt in &hit.options {
                if let Some(name) = opt.strip_prefix("force_action:") {
                    let action = match name {
                        "accept" => Some(Action::Accept),
                        "add_header" => Some(Action::AddHeader),
                        "greylist" => Some(Action::Greylist),
                        "soft_reject" => Some(Action::SoftReject),
                        "quarantine" => Some(Action::Quarantine),
                        "reject" => Some(Action::Reject),
                        _ => None,
                    };
                    if let Some(action) = action {
                        forced = Some(forced.map_or(action, |f: Action| f.max(action)));
                    }
                }
            }
        }
        if let Some(action) = forced {
            return (
                action,
                Some("Forced by custom spam rule".into()),
                Vec::new(),
            );
        }
        if active.contains("DMARC_POLICY_QUARANTINE") && score < thresholds.reject {
            return (
                Action::Quarantine,
                Some("Quarantined by DMARC policy (p=quarantine)".into()),
                Vec::new(),
            );
        }
        if active.contains("GUARD_GREYLIST_DEFER") && score < thresholds.reject {
            return (Action::Greylist, None, Vec::new());
        }

        // 3. Threshold-based disposition.
        let action = if score >= thresholds.reject {
            Action::Reject
        } else if score >= thresholds.quarantine {
            Action::Quarantine
        } else if score >= thresholds.soft_reject {
            Action::SoftReject
        } else if score >= thresholds.greylist {
            Action::Greylist
        } else if score >= thresholds.add_header {
            Action::AddHeader
        } else {
            Action::Accept
        };
        (action, None, Vec::new())
    }
}

/// Format standard mxshield verdict headers for downstream MTAs / mail stores.
pub fn format_verdict_headers(
    ctx: &ScanContext,
    score: f64,
    action: Action,
    symbols: &[SymbolHit],
) -> Vec<(String, String)> {
    let status = if score >= 4.0 { "Yes" } else { "No" };
    let symbol_list = symbols
        .iter()
        .map(|s| format!("{}({:.2})", s.name, s.score))
        .collect::<Vec<_>>()
        .join(", ");

    let mut headers = vec![
        ("X-MxShield-Score".into(), format!("{score:.2}")),
        (
            "X-MxShield-Status".into(),
            format!("{status}, action={}", action.as_str()),
        ),
    ];

    if !symbol_list.is_empty() {
        headers.push(("X-MxShield-Symbols".into(), symbol_list));
    }

    let mut auth_parts = Vec::new();
    for sym in symbols {
        match sym.name.as_str() {
            "SPF_PASS" => auth_parts.push("spf=pass".to_string()),
            "SPF_FAIL" => auth_parts.push("spf=fail".to_string()),
            "SPF_SOFTFAIL" => auth_parts.push("spf=softfail".to_string()),
            "DKIM_PASS" => auth_parts.push("dkim=pass".to_string()),
            "DKIM_FAIL" => auth_parts.push("dkim=fail".to_string()),
            "DMARC_PASS" => auth_parts.push("dmarc=pass".to_string()),
            "DMARC_FAIL" | "DMARC_POLICY_REJECT" | "DMARC_POLICY_QUARANTINE" => {
                if !auth_parts.iter().any(|p| p.starts_with("dmarc=")) {
                    auth_parts.push("dmarc=fail".to_string());
                }
            }
            "ARC_PASS" => auth_parts.push("arc=pass".to_string()),
            "ARC_FAIL" => auth_parts.push("arc=fail".to_string()),
            "BIMI_PASS" => auth_parts.push("bimi=pass".to_string()),
            "BIMI_FAIL" => auth_parts.push("bimi=fail".to_string()),
            "BIMI_NONE" => auth_parts.push("bimi=none".to_string()),
            _ => {}
        }
    }
    let auth_val = if auth_parts.is_empty() {
        format!("{}; none", ctx.hostname)
    } else {
        format!("{}; {}", ctx.hostname, auth_parts.join("; "))
    };
    headers.push(("Authentication-Results".into(), auth_val));

    headers
}
