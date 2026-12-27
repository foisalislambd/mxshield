//! Multi-token Robinson-Fisher chi-square Bayesian spam/ham classifier
//! and SimHash fuzzy body hashing with pluggable in-memory and Valkey/Redis storage.

pub mod fuzzy;
pub mod store;

use std::collections::HashSet;
use std::sync::Arc;

use crate::core::config::BayesConfig;
use crate::core::mime::extract_email_domain;
use crate::core::{MxShieldError, ParsedMessage, Rule, ScanContext, SymbolHit};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub use fuzzy::{
    hamming_distance, simhash_text, FileFuzzyStore, FuzzyHit, FuzzyRule, FuzzyStore,
    InMemoryFuzzyStore, RedisFuzzyStore,
};
pub use store::{
    BayesStore, BayesTotals, FileBayesStore, InMemoryBayesStore, RedisBayesStore, TokenCounts,
    GLOBAL_SCOPE,
};

const STOP_WORDS: &[&str] = &[
    "the", "and", "for", "that", "this", "with", "from", "your", "have", "are", "was", "were",
    "been", "will", "not", "but", "all", "can", "had", "her", "his", "one", "our", "out", "you",
];

/// Outcome of an automatic Bayesian learning attempt after scoring a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutolearnDecision {
    Disabled,
    LearnedSpam,
    LearnedHam,
    SkippedThreshold,
    SkippedBalance,
}

/// Outcome of a Robinson-Fisher Bayesian classification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BayesVerdict {
    pub probability: f64,
    pub learned_spam: u64,
    pub learned_ham: u64,
    pub tokens_used: usize,
    pub scope: String,
    pub sufficient_data: bool,
}

/// Extract multi-token features (body unigrams, body bigrams, and header-scoped tokens).
pub fn tokenize(msg: &ParsedMessage) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut tokens = Vec::new();

    let mut push = |tok: String| {
        if seen.insert(tok.clone()) {
            tokens.push(tok);
        }
    };

    // 1. Header-scoped tokens
    if let Some(subj) = &msg.subject {
        for w in normalize_words(subj) {
            push(format!("hdr:subject:{w}"));
        }
    }
    if let Some(dom) = msg.from_domain() {
        push(format!("hdr:from_dom:{dom}"));
    }
    if let Some(reply_to) = msg.header("reply-to").and_then(extract_email_domain) {
        push(format!("hdr:reply_to:{reply_to}"));
    }
    if let Some(mailer) = msg.header("x-mailer").or_else(|| msg.header("user-agent")) {
        for w in normalize_words(mailer).into_iter().take(4) {
            push(format!("hdr:mailer:{w}"));
        }
    }
    for url in &msg.urls {
        if let Some(rest) = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
        {
            if let Some(host) = rest.split(['/', '?', '#', ':']).next() {
                if !host.is_empty() {
                    push(format!("hdr:url_host:{}", host.to_ascii_lowercase()));
                }
            }
        }
    }

    // 2. Body unigrams and bigrams
    let body = msg.combined_text();
    let body_words = normalize_words(&body);
    for w in &body_words {
        push(format!("u:{w}"));
    }
    for pair in body_words.windows(2).take(256) {
        push(format!("b:{}+{}", pair[0], pair[1]));
    }

    tokens.truncate(512);
    tokens
}

fn normalize_words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .map(str::to_ascii_lowercase)
        .filter(|w| w.len() >= 3 && w.len() <= 40 && !STOP_WORDS.contains(&w.as_str()))
        .collect()
}

/// Exact inverse chi-square survival function for even degrees of freedom df = 2*n:
/// P(chi2 >= x) = exp(-m) * sum_{k=0}^{n-1} m^k / k! where m = x / 2.
fn inv_chi2_even(chi: f64, df: usize) -> f64 {
    if df == 0 {
        return 0.5;
    }
    let m = chi / 2.0;
    let half_df = (df / 2).max(1);
    let mut sum = (-m).exp();
    let mut term = sum;
    for k in 1..half_df {
        term *= m / (k as f64);
        sum += term;
        if term < 1e-15 {
            break;
        }
    }
    sum.clamp(0.0, 1.0)
}

/// Multi-token Robinson-Fisher chi-square Bayesian classifier.
pub struct BayesClassifier {
    config: BayesConfig,
    store: Arc<dyn BayesStore>,
}

impl std::fmt::Debug for BayesClassifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BayesClassifier")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl BayesClassifier {
    /// Construct a new BayesClassifier backed by the provided BayesStore.
    pub fn new(config: BayesConfig, store: Arc<dyn BayesStore>) -> Self {
        Self { config, store }
    }

    /// Train the classifier on a confirmed spam message in the given scope (or "global").
    pub async fn learn_spam(
        &self,
        msg: &ParsedMessage,
        scope: Option<&str>,
    ) -> Result<BayesTotals, MxShieldError> {
        let tokens = tokenize(msg);
        let sc = scope
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(GLOBAL_SCOPE);
        self.store.learn(sc, true, &tokens).await
    }

    /// Train the classifier on a confirmed ham message in the given scope (or "global").
    pub async fn learn_ham(
        &self,
        msg: &ParsedMessage,
        scope: Option<&str>,
    ) -> Result<BayesTotals, MxShieldError> {
        let tokens = tokenize(msg);
        let sc = scope
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(GLOBAL_SCOPE);
        self.store.learn(sc, false, &tokens).await
    }

    /// Evaluate autolearn thresholds and class-balance ratio, learning the message as spam or ham when qualified.
    pub async fn maybe_autolearn(
        &self,
        msg: &ParsedMessage,
        score: f64,
        scope: Option<&str>,
    ) -> Result<AutolearnDecision, MxShieldError> {
        if !self.config.autolearn_enabled {
            return Ok(AutolearnDecision::Disabled);
        }

        let target_spam = if score >= self.config.autolearn_spam_threshold {
            true
        } else if score <= self.config.autolearn_ham_threshold {
            false
        } else {
            return Ok(AutolearnDecision::SkippedThreshold);
        };

        let sc = scope
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(GLOBAL_SCOPE);
        let totals = self.store.get_totals(sc).await?;
        let total_docs = totals.spam_docs + totals.ham_docs;

        // Balance guard prevents runaway single-class skew once past min_learns.
        if total_docs >= self.config.min_learns * 2 {
            let ratio = self.config.autolearn_balance_ratio.clamp(0.5, 1.0);
            let target_count = if target_spam {
                totals.spam_docs
            } else {
                totals.ham_docs
            };
            if (target_count as f64) / (total_docs as f64) > ratio {
                return Ok(AutolearnDecision::SkippedBalance);
            }
        }

        let tokens = tokenize(msg);
        self.store.learn(sc, target_spam, &tokens).await?;
        Ok(if target_spam {
            AutolearnDecision::LearnedSpam
        } else {
            AutolearnDecision::LearnedHam
        })
    }

    /// Run a token TTL and cardinality expiry sweep for the given scope.
    pub async fn expire_stale_tokens(
        &self,
        scope: Option<&str>,
        now_unix: u64,
    ) -> Result<u64, MxShieldError> {
        let sc = scope
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(GLOBAL_SCOPE);
        self.store
            .expire_tokens(
                sc,
                now_unix,
                self.config.token_ttl_secs,
                self.config.max_tokens_per_scope,
            )
            .await
    }

    /// Classify a message using Robinson-Fisher chi-square combination.
    /// When a user scope is provided and has enough training data, uses it; otherwise falls back to global.
    pub async fn classify(
        &self,
        msg: &ParsedMessage,
        scope: Option<&str>,
    ) -> Result<BayesVerdict, MxShieldError> {
        let chosen_scope = if let Some(user) = scope.filter(|s| !s.trim().is_empty()) {
            let t = self.store.get_totals(user).await?;
            if t.spam_docs >= self.config.min_learns && t.ham_docs >= self.config.min_learns {
                user.to_string()
            } else {
                GLOBAL_SCOPE.to_string()
            }
        } else {
            GLOBAL_SCOPE.to_string()
        };

        let totals = self.store.get_totals(&chosen_scope).await?;
        if totals.spam_docs < self.config.min_learns || totals.ham_docs < self.config.min_learns {
            return Ok(BayesVerdict {
                probability: 0.5,
                learned_spam: totals.spam_docs,
                learned_ham: totals.ham_docs,
                tokens_used: 0,
                scope: chosen_scope,
                sufficient_data: false,
            });
        }

        let tokens = tokenize(msg);
        let counts = self.store.get_token_counts(&chosen_scope, &tokens).await?;

        let s_strength = 1.0_f64;
        let x_prior = 0.5_f64;
        let total_spam = (totals.spam_docs as f64).max(1.0);
        let total_ham = (totals.ham_docs as f64).max(1.0);

        let mut probs: Vec<f64> = Vec::new();
        for tok in &tokens {
            if let Some(c) = counts.get(tok) {
                let n = (c.spam + c.ham) as f64;
                if n <= 0.0 {
                    continue;
                }
                let bad_rate = ((c.spam as f64) / total_spam).min(1.0);
                let good_rate = ((c.ham as f64) / total_ham).min(1.0);
                let raw_p = bad_rate / (bad_rate + good_rate).max(1e-9);
                let smoothed = (s_strength * x_prior + n * raw_p) / (s_strength + n);
                probs.push(smoothed.clamp(0.001, 0.999));
            }
        }

        if probs.is_empty() {
            return Ok(BayesVerdict {
                probability: 0.5,
                learned_spam: totals.spam_docs,
                learned_ham: totals.ham_docs,
                tokens_used: 0,
                scope: chosen_scope,
                sufficient_data: true,
            });
        }

        // Select up to 32 most informative tokens (furthest from 0.5)
        probs.sort_by(|a, b| {
            let da = (*a - 0.5).abs();
            let db = (*b - 0.5).abs();
            db.total_cmp(&da)
        });
        probs.truncate(32);

        let n = probs.len();
        let sum_ln_p: f64 = probs.iter().map(|p| p.ln()).sum();
        let sum_ln_1mp: f64 = probs.iter().map(|p| (1.0 - p).ln()).sum();

        let h = inv_chi2_even(-2.0 * sum_ln_p, 2 * n);
        let s = inv_chi2_even(-2.0 * sum_ln_1mp, 2 * n);
        let combined = ((1.0 + h - s) / 2.0).clamp(0.0, 1.0);

        Ok(BayesVerdict {
            probability: combined,
            learned_spam: totals.spam_docs,
            learned_ham: totals.ham_docs,
            tokens_used: n,
            scope: chosen_scope,
            sufficient_data: true,
        })
    }
}

/// ScoringEngine Rule wrapping BayesClassifier.
pub struct BayesRule {
    config: BayesConfig,
    classifier: Arc<BayesClassifier>,
}

impl std::fmt::Debug for BayesRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BayesRule")
            .field("enabled", &self.config.enabled)
            .finish_non_exhaustive()
    }
}

impl BayesRule {
    /// Create a BayesRule using the shared BayesClassifier.
    pub fn new(config: BayesConfig, classifier: Arc<BayesClassifier>) -> Self {
        Self { config, classifier }
    }
}

#[async_trait]
impl Rule for BayesRule {
    fn name(&self) -> &'static str {
        "bayes"
    }

    #[tracing::instrument(skip(self, ctx), fields(user = ?ctx.user))]
    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }
        let verdict = self
            .classifier
            .classify(&ctx.message, ctx.user.as_deref())
            .await?;
        if !verdict.sufficient_data {
            return Ok(Vec::new());
        }

        if verdict.probability >= 0.85 {
            let scaled = self.config.spam_weight * ((verdict.probability - 0.5) * 2.0);
            Ok(vec![SymbolHit::new(
                "BAYES_SPAM",
                (scaled * 100.0).round() / 100.0,
                format!(
                    "Robinson-Fisher Bayes spam probability {:.1}% (scope={})",
                    verdict.probability * 100.0,
                    verdict.scope
                ),
            )
            .with_option(format!("{:.3}", verdict.probability))])
        } else if verdict.probability <= 0.15 {
            let scaled = self.config.ham_weight * ((0.5 - verdict.probability) * 2.0);
            Ok(vec![SymbolHit::new(
                "BAYES_HAM",
                (scaled * 100.0).round() / 100.0,
                format!(
                    "Robinson-Fisher Bayes ham probability {:.1}% (scope={})",
                    (1.0 - verdict.probability) * 100.0,
                    verdict.scope
                ),
            )
            .with_option(format!("{:.3}", verdict.probability))])
        } else {
            Ok(Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn robinson_fisher_bayes_classifies_spam_and_ham_with_per_user_scope() {
        let store = Arc::new(InMemoryBayesStore::default());
        let cfg = BayesConfig {
            min_learns: 2,
            ..BayesConfig::default()
        };
        let classifier = BayesClassifier::new(cfg, store);

        let spam1 = ParsedMessage::parse(
            b"From: promo@bad.biz\r\nSubject: Free Crypto Giveaway\r\n\r\nClaim bitcoin jackpot prize now click link\r\n",
        )
        .expect("parse");
        let spam2 = ParsedMessage::parse(
            b"From: win@bad.biz\r\nSubject: Urgent Lottery Jackpot\r\n\r\nClaim free bitcoin prize money immediately\r\n",
        )
        .expect("parse");
        let ham1 = ParsedMessage::parse(
            b"From: alice@corp.org\r\nSubject: Rust Sprint Planning\r\n\r\nLet us review the quarterly architecture roadmap tomorrow\r\n",
        )
        .expect("parse");
        let ham2 = ParsedMessage::parse(
            b"From: bob@corp.org\r\nSubject: Engineering Deployment Notes\r\n\r\nPostgreSQL migration and tokio scheduler metrics look healthy\r\n",
        )
        .expect("parse");

        classifier.learn_spam(&spam1, None).await.expect("learn");
        classifier.learn_spam(&spam2, None).await.expect("learn");
        classifier.learn_ham(&ham1, None).await.expect("learn");
        classifier.learn_ham(&ham2, None).await.expect("learn");

        let probe_spam = ParsedMessage::parse(
            b"From: alert@bad.biz\r\nSubject: Bitcoin Jackpot\r\n\r\nClaim your free bitcoin jackpot prize now\r\n",
        )
        .expect("parse");
        let v_spam = classifier
            .classify(&probe_spam, None)
            .await
            .expect("classify");
        assert!(v_spam.sufficient_data);
        assert!(
            v_spam.probability > 0.85,
            "expected spam prob > 0.85, got {}",
            v_spam.probability
        );

        let probe_ham = ParsedMessage::parse(
            b"From: dev@corp.org\r\nSubject: Rust Architecture\r\n\r\nReview the PostgreSQL migration roadmap tomorrow\r\n",
        )
        .expect("parse");
        let v_ham = classifier
            .classify(&probe_ham, None)
            .await
            .expect("classify");
        assert!(
            v_ham.probability < 0.15,
            "expected ham prob < 0.15, got {}",
            v_ham.probability
        );

        // Per-user scope falls back to global until user has min_learns
        let v_user = classifier
            .classify(&probe_spam, Some("alice@corp.org"))
            .await
            .expect("classify");
        assert_eq!(v_user.scope, GLOBAL_SCOPE);
    }

    #[tokio::test]
    async fn simhash_fuzzy_detects_near_duplicate_spam_body() {
        let store = Arc::new(InMemoryFuzzyStore::default());
        let original = "Congratulations winner you have been selected for an exclusive offshore wire transfer of five million dollars reply immediately with your bank account details";
        let near_dup = "Congratulations winner you have been selected for an exclusive offshore wire transfer of six million dollars reply immediately with your bank account details";
        let unrelated = "Please find attached the minutes from Tuesday morning engineering standup regarding database backups and TLS certificate renewal";

        let fp_orig = simhash_text(original);
        let fp_near = simhash_text(near_dup);
        let fp_other = simhash_text(unrelated);

        store
            .record(fp_orig, "419_scam", 7.0)
            .await
            .expect("record");

        let hit = store.find_nearest(fp_near, 12).await.expect("search");
        assert!(
            hit.is_some(),
            "expected near-duplicate match, dist={}",
            hamming_distance(fp_orig, fp_near)
        );
        let miss = store.find_nearest(fp_other, 8).await.expect("search");
        assert!(miss.is_none(), "expected unrelated text not to match");
    }

    #[tokio::test]
    async fn bayes_token_expiry_lru_eviction_and_autolearn_balance() {
        let store = Arc::new(InMemoryBayesStore::default());
        let cfg = BayesConfig {
            min_learns: 2,
            autolearn_enabled: true,
            autolearn_spam_threshold: 10.0,
            autolearn_ham_threshold: -1.0,
            autolearn_balance_ratio: 0.75,
            token_ttl_secs: 3600,
            max_tokens_per_scope: 5,
            ..BayesConfig::default()
        };
        let classifier = BayesClassifier::new(cfg, Arc::clone(&store) as Arc<dyn BayesStore>);

        // Seed old tokens at t = 1000 and fresh tokens at t = 5000
        store
            .learn_at(
                GLOBAL_SCOPE,
                true,
                &["old1".into(), "old2".into(), "old3".into()],
                1000,
            )
            .await
            .expect("learn old");
        store
            .learn_at(
                GLOBAL_SCOPE,
                false,
                &[
                    "new1".into(),
                    "new2".into(),
                    "new3".into(),
                    "new4".into(),
                    "new5".into(),
                    "new6".into(),
                ],
                5000,
            )
            .await
            .expect("learn new");

        // At t = 5500 with ttl = 3600, cutoff is 1900 -> 3 old tokens expire + 1 excess evicted to cap at 5
        let removed = classifier
            .expire_stale_tokens(None, 5500)
            .await
            .expect("expire");
        assert_eq!(removed, 4);
        assert_eq!(store.token_count(GLOBAL_SCOPE), 5);

        // Autolearn tests
        let spam_msg = ParsedMessage::parse(
            b"From: bad@spam.example\r\nSubject: Free lottery\r\n\r\nClaim million dollars now",
        )
        .expect("parse");
        let ham_msg = ParsedMessage::parse(
            b"From: alice@corp.example\r\nSubject: Meeting\r\n\r\nSee you at standup tomorrow",
        )
        .expect("parse");

        assert_eq!(
            classifier
                .maybe_autolearn(&spam_msg, 14.0, None)
                .await
                .expect("autolearn spam"),
            AutolearnDecision::LearnedSpam
        );
        assert_eq!(
            classifier
                .maybe_autolearn(&ham_msg, -2.0, None)
                .await
                .expect("autolearn ham"),
            AutolearnDecision::LearnedHam
        );
        assert_eq!(
            classifier
                .maybe_autolearn(&ham_msg, 3.0, None)
                .await
                .expect("autolearn skip"),
            AutolearnDecision::SkippedThreshold
        );
    }
}
