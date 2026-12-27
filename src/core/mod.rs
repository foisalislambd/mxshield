//! Core MIME parsing, configuration, rule pipeline, and symbol scoring engine for mxshield.

pub mod config;
pub mod error;
pub mod mime;
pub mod rules;
pub mod scoring;
pub mod settings;

pub use config::MxShieldConfig;
pub use error::MxShieldError;
pub use mime::{Attachment, Header, ParsedMessage};
pub use rules::{HeaderSanityRule, RuleCategory, RuleDescriptor, RuleRegistry};
pub use scoring::{
    evaluate_symbol_expression, Action, ForceActionRule, HeaderChange, Rule, ScanContext,
    ScanVerdict, ScoringEngine, SymbolHit,
};
pub use settings::{SettingsStore, UserSettingsRule};

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;

    use super::*;
    use crate::core::config::ThresholdsConfig;

    struct StaticRule(Vec<SymbolHit>);

    #[async_trait::async_trait]
    impl Rule for StaticRule {
        fn name(&self) -> &'static str {
            "static"
        }

        async fn evaluate(&self, _ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn parses_multipart_mime_with_base64_attachment_and_urls() {
        let raw = concat!(
            "From: Alice <alice@example.com>\r\n",
            "To: Bob <bob@example.org>\r\n",
            "Subject: Quarterly Report\r\n",
            "Date: Fri, 18 Dec 2026 10:00:00 +0000\r\n",
            "Message-ID: <abc123@example.com>\r\n",
            "Content-Type: multipart/mixed; boundary=\"BOUND123\"\r\n",
            "\r\n",
            "--BOUND123\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Hello Bob, check https://example.com/report for details.\r\n",
            "--BOUND123\r\n",
            "Content-Type: application/pdf; name=\"report.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"report.pdf\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "JVBERi0xLjQgdGVzdA==\r\n",
            "--BOUND123--\r\n"
        );

        let parsed = ParsedMessage::parse(raw.as_bytes()).expect("valid mime");
        assert_eq!(parsed.from_domain().as_deref(), Some("example.com"));
        assert_eq!(parsed.subject.as_deref(), Some("Quarterly Report"));
        assert!(parsed.text_body.contains("Hello Bob"));
        assert_eq!(parsed.urls, vec!["https://example.com/report"]);
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(
            parsed.attachments[0].filename.as_deref(),
            Some("report.pdf")
        );
        assert!(parsed.attachments[0].data.starts_with(b"%PDF-1.4"));
    }

    #[tokio::test]
    async fn scoring_engine_applies_thresholds_and_weight_overrides() {
        let raw = b"Subject: WIN FREE MONEY NOW\r\n\r\nClick here!";
        let ctx = ScanContext::from_raw(raw.to_vec()).expect("parse");

        let mut overrides = HashMap::new();
        overrides.insert("MISSING_FROM".into(), 6.0);

        let mut engine = ScoringEngine::new(ThresholdsConfig::default(), overrides);
        engine.add_rule(Arc::new(HeaderSanityRule));

        let verdict = engine.scan(&ctx).await.expect("scan");
        assert!(
            verdict.score >= 10.0,
            "expected score >= 10, got {}",
            verdict.score
        );
        assert_eq!(verdict.action, Action::SoftReject);
        assert!(verdict.headers.iter().any(|(k, _)| k == "X-MxShield-Score"));
        assert!(verdict
            .headers
            .iter()
            .any(|(k, _)| k == "Authentication-Results"));
    }

    #[tokio::test]
    async fn scoring_engine_quarantine_force_actions_and_bimi_auth_results() {
        let active: HashSet<&str> = ["DMARC_FAIL", "PHISHING_URL"].into_iter().collect();
        assert!(evaluate_symbol_expression(
            "DMARC_FAIL && (PHISHING_URL || SPF_FAIL)",
            &active
        ));
        assert!(!evaluate_symbol_expression(
            "DMARC_FAIL && !PHISHING_URL",
            &active
        ));

        let raw = b"From: alice@example.com\r\nSubject: Test\r\n\r\nBody";
        let ctx = ScanContext::from_raw(raw.to_vec()).expect("parse");

        // 1. Threshold-triggered quarantine (score 13.0 >= 12.0 and < 15.0)
        let mut engine = ScoringEngine::new(ThresholdsConfig::default(), HashMap::new());
        engine.add_rule(Arc::new(StaticRule(vec![
            SymbolHit::new("SUSPICIOUS_BODY", 13.5, "High spam score"),
            SymbolHit::new("BIMI_PASS", -0.1, "BIMI verified"),
        ])));
        let v_quar = engine.scan(&ctx).await.expect("scan");
        assert_eq!(v_quar.action, Action::Quarantine);
        assert!(v_quar.quarantine_reason.is_some());
        let auth_hdr = v_quar
            .headers
            .iter()
            .find(|(k, _)| k == "Authentication-Results")
            .map_or("", |(_, v)| v.as_str());
        assert!(
            auth_hdr.contains("bimi=pass"),
            "expected bimi=pass in {auth_hdr}"
        );

        // 2. Force-action rule overrides score to Quarantine with header change
        let fa = ForceActionRule {
            name: "quarantine_phish".into(),
            expression: "DMARC_FAIL && PHISHING_URL".into(),
            action: Action::Quarantine,
            priority: 10,
            message: Some("Quarantined phishing attempt".into()),
            header_changes: vec![HeaderChange::Change {
                index: 1,
                name: "Subject".into(),
                value: "[QUARANTINE] Test".into(),
            }],
        };
        let mut engine2 = ScoringEngine::new(ThresholdsConfig::default(), HashMap::new())
            .with_force_actions(vec![fa]);
        engine2.add_rule(Arc::new(StaticRule(vec![
            SymbolHit::new("DMARC_FAIL", 2.0, "DMARC failed"),
            SymbolHit::new("PHISHING_URL", 2.0, "Phishing URL"),
        ])));
        let v_fa = engine2.scan(&ctx).await.expect("scan");
        assert_eq!(v_fa.action, Action::Quarantine);
        assert_eq!(
            v_fa.quarantine_reason.as_deref(),
            Some("Quarantined phishing attempt")
        );
        assert_eq!(v_fa.header_changes.len(), 1);
    }
}
