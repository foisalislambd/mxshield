//! Modular built-in heuristic rule registry (64+ production anti-spam, phishing, HTML/URI, and attachment rules).

mod attachments;
mod headers;
mod html_uri;
mod phishing;

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::core::error::MxShieldError;
use crate::core::scoring::{Rule, ScanContext, SymbolHit};

/// High-level category for a built-in heuristic rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    HeaderAnomaly,
    PhishingBec,
    HtmlUri,
    AttachmentArchive,
}

/// Metadata describing a single built-in heuristic rule in `RuleRegistry`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleDescriptor {
    pub symbol: String,
    pub category: RuleCategory,
    pub default_weight: f64,
    pub description: String,
}

impl RuleDescriptor {
    pub fn new(
        symbol: impl Into<String>,
        category: RuleCategory,
        default_weight: f64,
        description: impl Into<String>,
    ) -> Self {
        Self {
            symbol: symbol.into(),
            category,
            default_weight,
            description: description.into(),
        }
    }
}

/// Configurable registry of 65 built-in production heuristic rules covering RFC/header anomalies,
/// phishing & BEC, HTML/URI inspection, and malicious attachments/archives.
#[derive(Debug, Clone)]
pub struct RuleRegistry {
    descriptors: Vec<RuleDescriptor>,
    disabled: HashSet<String>,
    weight_overrides: HashMap<String, f64>,
}

impl Default for RuleRegistry {
    fn default() -> Self {
        Self::with_builtin_rules()
    }
}

impl RuleRegistry {
    /// Construct a registry populated with all 65 built-in production heuristic rules.
    pub fn with_builtin_rules() -> Self {
        let mut descriptors = Vec::with_capacity(65);
        descriptors.extend(headers::descriptors());
        descriptors.extend(phishing::descriptors());
        descriptors.extend(html_uri::descriptors());
        descriptors.extend(attachments::descriptors());
        Self {
            descriptors,
            disabled: HashSet::new(),
            weight_overrides: HashMap::new(),
        }
    }

    /// Total number of registered built-in rules.
    pub fn rule_count(&self) -> usize {
        self.descriptors.len()
    }

    /// Return metadata descriptors for all registered rules.
    pub fn descriptors(&self) -> &[RuleDescriptor] {
        &self.descriptors
    }

    /// Disable a rule by symbol name so it will not emit hits.
    pub fn disable_rule(&mut self, symbol: &str) {
        self.disabled.insert(symbol.to_string());
    }

    /// Re-enable a previously disabled rule.
    pub fn enable_rule(&mut self, symbol: &str) {
        self.disabled.remove(symbol);
    }

    /// Override the default score weight for a specific built-in rule symbol.
    pub fn set_weight(&mut self, symbol: impl Into<String>, weight: f64) {
        self.weight_overrides.insert(symbol.into(), weight);
    }

    /// Evaluate all enabled built-in rules synchronously against a `ScanContext`.
    pub fn evaluate_sync(&self, ctx: &ScanContext) -> Vec<SymbolHit> {
        let mut raw = Vec::new();
        raw.extend(headers::evaluate(ctx));
        raw.extend(phishing::evaluate(ctx));
        raw.extend(html_uri::evaluate(ctx));
        raw.extend(attachments::evaluate(ctx));

        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(raw.len());
        for mut hit in raw {
            if self.disabled.contains(&hit.name) || !seen.insert(hit.name.clone()) {
                continue;
            }
            if let Some(&w) = self.weight_overrides.get(&hit.name) {
                hit.score = w;
            }
            out.push(hit);
        }
        out
    }
}

#[async_trait]
impl Rule for RuleRegistry {
    fn name(&self) -> &'static str {
        "builtin_rule_registry"
    }

    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        Ok(self.evaluate_sync(ctx))
    }
}

/// Built-in structural RFC 5322 header validation rule (retained for backwards compatibility).
#[derive(Debug, Default)]
pub struct HeaderSanityRule;

#[async_trait]
impl Rule for HeaderSanityRule {
    fn name(&self) -> &'static str {
        "header_sanity"
    }

    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        Ok(headers::evaluate(ctx))
    }
}
