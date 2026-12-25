//! Email authentication (SPF RFC 7208, DKIM RFC 6376, DMARC RFC 7489, ARC RFC 8617)
//! and parallel DNSBL/RBL/URIBL reputation checks for mxshield.

pub mod arc;
pub mod bimi;
pub mod dkim;
pub mod dmarc;
pub mod dns;
pub mod dnsbl;
pub mod spf;

use std::sync::{Arc, RwLock};

use crate::core::config::AuthConfig;
use crate::core::{MxShieldError, Rule, ScanContext, SymbolHit};
use async_trait::async_trait;

pub use arc::{sign_arc_set, verify_arc, ArcResult};
pub use bimi::{
    dmarc_meets_bimi_precondition, evaluate_bimi, parse_bimi_record, parse_bimi_selector_header,
    validate_bimi_url, validate_svg_tiny_ps, BimiEvaluation, BimiRecord, BimiStatus,
    DEFAULT_BIMI_SELECTOR,
};
pub use dkim::{
    verify_dkim, verify_dkim_at, Canonicalization, DkimPublicKey, DkimResult, DkimSigner,
    DkimSigningKey, DkimStatus, SigningAlgorithm,
};
pub use dmarc::{
    apply_pct_sampling, domains_aligned, evaluate_dmarc, evaluate_dmarc_with_sample,
    generate_rua_aggregate_xml, generate_rua_aggregate_xml_gz, organizational_domain,
    AlignmentMode, DmarcEvaluation, DmarcPolicy, DmarcRecord, DmarcRuaEvent, RuaReportMetadata,
};
pub use dns::{DnsResolver, HickoryDnsResolver, MockDnsResolver, DEFAULT_DNS_TIMEOUT};
pub use dnsbl::{check_dnsbl_parallel, check_uribl_parallel, reverse_ipv4, reverse_ipv6};
pub use spf::{evaluate_spf, evaluate_spf_full, SpfResult};

/// ScoringEngine Rule evaluating SPF, DKIM, DMARC, ARC, DNSBL, and URIBL.
pub struct AuthAndReputationRule {
    config: AuthConfig,
    dns: Arc<dyn DnsResolver>,
    rua_events: RwLock<Vec<DmarcRuaEvent>>,
}

impl std::fmt::Debug for AuthAndReputationRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthAndReputationRule")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl AuthAndReputationRule {
    /// Construct an AuthAndReputationRule backed by the provided DnsResolver.
    pub fn new(config: AuthConfig, dns: Arc<dyn DnsResolver>) -> Self {
        Self {
            config,
            dns,
            rua_events: RwLock::new(Vec::new()),
        }
    }

    /// Drain collected DMARC RUA aggregate report events for export.
    pub fn drain_rua_events(&self) -> Vec<DmarcRuaEvent> {
        self.rua_events
            .write()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default()
    }
}

#[async_trait]
impl Rule for AuthAndReputationRule {
    fn name(&self) -> &'static str {
        "auth_and_reputation"
    }

    #[tracing::instrument(skip(self, ctx), fields(client_ip = ?ctx.client_ip, from = ?ctx.message.from_domain()))]
    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }

        let mut hits = Vec::new();
        let sender_domain = ctx.sender_domain();
        let from_domain = ctx.message.from_domain();

        // 1. SPF (RFC 7208)
        let mut spf_result = SpfResult::None;
        if self.config.check_spf {
            if let (Some(ip), Some(dom)) = (ctx.client_ip, sender_domain.as_deref()) {
                let sender = ctx.envelope_from.as_deref().unwrap_or("postmaster@unknown");
                let helo = ctx.helo.as_deref().unwrap_or(dom);
                spf_result = evaluate_spf_full(self.dns.as_ref(), ip, dom, sender, helo).await;
                match spf_result {
                    SpfResult::Pass => hits.push(
                        SymbolHit::new("SPF_PASS", -0.5, "SPF validation passed").with_option(dom),
                    ),
                    SpfResult::Fail => hits.push(
                        SymbolHit::new("SPF_FAIL", 4.0, "SPF hard fail (-all)").with_option(dom),
                    ),
                    SpfResult::SoftFail => hits.push(
                        SymbolHit::new("SPF_SOFTFAIL", 2.0, "SPF soft fail (~all)")
                            .with_option(dom),
                    ),
                    SpfResult::PermError => hits.push(
                        SymbolHit::new("SPF_PERMERROR", 1.5, "SPF permanent DNS/syntax error")
                            .with_option(dom),
                    ),
                    SpfResult::TempError => hits.push(
                        SymbolHit::new("SPF_TEMPERROR", 0.5, "SPF temporary DNS error")
                            .with_option(dom),
                    ),
                    SpfResult::Neutral | SpfResult::None => {}
                }
            }
        }

        // 2. DKIM (RFC 6376)
        let mut dkim_results = Vec::new();
        if self.config.check_dkim {
            dkim_results = verify_dkim(self.dns.as_ref(), &ctx.raw_message).await;
            let any_pass = dkim_results.iter().any(|r| r.status == DkimStatus::Pass);
            if any_pass {
                for r in dkim_results.iter().filter(|r| r.status == DkimStatus::Pass) {
                    hits.push(
                        SymbolHit::new("DKIM_PASS", -0.5, "Valid DKIM cryptographic signature")
                            .with_option(format!("{}:{}", r.domain, r.algorithm)),
                    );
                }
            } else if !dkim_results.is_empty() {
                for r in &dkim_results {
                    let reason = r.reason.as_deref().unwrap_or("verification failed");
                    hits.push(
                        SymbolHit::new("DKIM_FAIL", 2.5, format!("DKIM failure: {reason}"))
                            .with_option(r.domain.clone()),
                    );
                }
            }
        }

        // 3. DMARC (RFC 7489)
        let mut dmarc_eval: Option<DmarcEvaluation> = None;
        if self.config.check_dmarc {
            if let Some(fdom) = from_domain.as_deref() {
                let eval = evaluate_dmarc(
                    self.dns.as_ref(),
                    fdom,
                    sender_domain.as_deref(),
                    spf_result,
                    &dkim_results,
                    ctx.client_ip,
                    self.config.dmarc_emit_rua_events,
                )
                .await;

                if let Some(evt) = eval.rua_event.clone() {
                    if let Ok(mut guard) = self.rua_events.write() {
                        guard.push(evt);
                    }
                }

                if eval.record.is_some() {
                    if eval.pass {
                        hits.push(
                            SymbolHit::new("DMARC_PASS", -0.5, "DMARC alignment passed")
                                .with_option(fdom),
                        );
                    } else {
                        let score = match eval.applied_policy {
                            DmarcPolicy::Reject => 6.0,
                            DmarcPolicy::Quarantine => 4.0,
                            DmarcPolicy::None => 1.0,
                        };
                        hits.push(
                            SymbolHit::new(
                                "DMARC_FAIL",
                                score,
                                format!("DMARC failed with policy {:?}", eval.applied_policy),
                            )
                            .with_option(fdom),
                        );
                        if eval.applied_policy == DmarcPolicy::Quarantine {
                            hits.push(
                                SymbolHit::new(
                                    "DMARC_POLICY_QUARANTINE",
                                    0.0,
                                    "DMARC applied policy requests quarantine",
                                )
                                .with_option(fdom),
                            );
                        } else if eval.applied_policy == DmarcPolicy::Reject {
                            hits.push(
                                SymbolHit::new(
                                    "DMARC_POLICY_REJECT",
                                    0.0,
                                    "DMARC applied policy requests reject",
                                )
                                .with_option(fdom),
                            );
                        }
                    }
                }
                dmarc_eval = Some(eval);
            }
        }

        // 3b. BIMI (draft-ietf-brand-indicators-for-message-identification)
        if self.config.check_bimi {
            if let (Some(fdom), Some(ref deval)) = (from_domain.as_deref(), dmarc_eval) {
                let selector = ctx
                    .message
                    .header("bimi-selector")
                    .and_then(parse_bimi_selector_header);
                let bimi = evaluate_bimi(
                    self.dns.as_ref(),
                    fdom,
                    selector.as_deref(),
                    deval,
                    self.config.bimi_require_vmc,
                )
                .await;
                match bimi.status {
                    BimiStatus::Pass => {
                        let mut hit = SymbolHit::new(
                            "BIMI_PASS",
                            -0.1,
                            "Valid BIMI indicator record with DMARC enforcement",
                        )
                        .with_option(fdom);
                        if let Some(rec) = &bimi.record {
                            if let Some(l) = &rec.logo_url {
                                hit = hit.with_option(format!("l={l}"));
                            }
                            if let Some(a) = &rec.authority_url {
                                hit = hit.with_option(format!("a={a}"));
                            }
                        }
                        hits.push(hit);
                    }
                    BimiStatus::Fail => {
                        let reason = bimi.reason.as_deref().unwrap_or("invalid BIMI record");
                        hits.push(
                            SymbolHit::new(
                                "BIMI_FAIL",
                                0.5,
                                format!("BIMI validation failed: {reason}"),
                            )
                            .with_option(fdom),
                        );
                    }
                    BimiStatus::None => {
                        hits.push(
                            SymbolHit::new("BIMI_NONE", 0.0, "No BIMI record published")
                                .with_option(fdom),
                        );
                    }
                    BimiStatus::Declined | BimiStatus::Skipped | BimiStatus::TempError => {}
                }
            }
        }

        // 4. ARC (RFC 8617)
        if self.config.check_arc {
            match verify_arc(self.dns.as_ref(), &ctx.raw_message).await {
                ArcResult::Pass => hits.push(SymbolHit::new(
                    "ARC_PASS",
                    -0.3,
                    "Valid ARC authenticated received chain",
                )),
                ArcResult::Fail => hits.push(SymbolHit::new(
                    "ARC_FAIL",
                    2.0,
                    "ARC chain cryptographic or sequence validation failed",
                )),
                ArcResult::None => {}
            }
        }

        // 5. Parallel DNSBL (IPv4 & IPv6)
        if let Some(ip) = ctx.client_ip {
            let dnsbl_hits = check_dnsbl_parallel(
                Arc::clone(&self.dns),
                ip,
                &self.config.dnsbl_zones,
                &self.config.dnsbl_weights,
            )
            .await;
            hits.extend(dnsbl_hits);
        }

        // 6. Parallel URIBL / SURBL
        let uribl_hits = check_uribl_parallel(
            Arc::clone(&self.dns),
            &ctx.message.urls,
            &self.config.surbl_zones,
            &self.config.uribl_weights,
        )
        .await;
        hits.extend(uribl_hits);

        Ok(hits)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use rsa::PrivateKey;

    use super::*;

    #[tokio::test]
    async fn spf_recursive_include_ip4_ip6_mx_and_10_lookup_permerror() {
        let dns = MockDnsResolver::default();
        dns.add_txt(
            "example.com",
            vec!["v=spf1 include:_spf.partner.example ip6:2001:db8::/32 mx -all".into()],
        );
        dns.add_txt(
            "_spf.partner.example",
            vec!["v=spf1 ip4:203.0.113.0/24 ~all".into()],
        );
        dns.add_mx("example.com", vec!["mail.example.com".into()]);
        dns.add_a("mail.example.com", vec![Ipv4Addr::new(198, 51, 100, 10)]);

        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
                "example.com"
            )
            .await,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V6("2001:db8::1234".parse::<Ipv6Addr>().expect("v6")),
                "example.com"
            )
            .await,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                "example.com"
            )
            .await,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate_spf(&dns, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), "example.com").await,
            SpfResult::Fail
        );

        // 11-deep include chain must hit the RFC 7208 10-DNS-lookup PermError limit.
        for i in 0..12 {
            dns.add_txt(
                format!("chain{i}.example"),
                vec![format!("v=spf1 include:chain{}.example -all", i + 1)],
            );
        }
        dns.add_txt(
            "chain12.example",
            vec!["v=spf1 ip4:198.51.100.1 -all".into()],
        );
        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                "chain0.example"
            )
            .await,
            SpfResult::PermError
        );
    }

    #[tokio::test]
    async fn real_ed25519_and_rsa_dkim_roundtrip_tamper_and_dmarc_alignment() {
        let dns = Arc::new(MockDnsResolver::default());
        let raw_msg = concat!(
            "From: Alice <alice@mail.example.com>\r\n",
            "To: Bob <bob@example.org>\r\n",
            "Subject: Quarterly Financials\r\n",
            "Date: Fri, 18 Dec 2026 12:00:00 +0000\r\n",
            "Message-ID: <msg1@mail.example.com>\r\n",
            "\r\n",
            "Hello Bob,\r\nHere are the Q4 numbers.\r\n"
        )
        .as_bytes();

        // Ed25519 sign + verify
        let ed_key = DkimSigningKey::Ed25519(ed25519_dalek::SigningKey::generate(
            &mut rsa::rand_core::UnwrapErr(getrandom::SysRng),
        ));
        dns.add_txt(
            "ed1._domainkey.example.com",
            vec![ed_key.dns_txt_record().expect("txt")],
        );
        let ed_signer = DkimSigner::new("example.com", "ed1", ed_key);
        let ed_signed = ed_signer
            .sign_message(raw_msg, 1_700_000_000)
            .expect("sign ed");

        let res = verify_dkim_at(dns.as_ref(), &ed_signed, 1_700_000_010).await;
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].status, DkimStatus::Pass);
        assert_eq!(res[0].algorithm, "ed25519-sha256");

        // Tamper body -> Fail
        let mut tampered = ed_signed.clone();
        tampered.extend_from_slice(b"TAMPERED");
        let res_tampered = verify_dkim_at(dns.as_ref(), &tampered, 1_700_000_010).await;
        assert_eq!(res_tampered[0].status, DkimStatus::Fail);

        // RSA-2048 sign + verify
        let rsa_priv = PrivateKey::new(&mut getrandom::SysRng, 2048).expect("rsa keygen");
        let rsa_key = DkimSigningKey::Rsa(Box::new(rsa_priv));
        dns.add_txt(
            "rsa1._domainkey.example.com",
            vec![rsa_key.dns_txt_record().expect("txt")],
        );
        let rsa_signer = DkimSigner::new("example.com", "rsa1", rsa_key);
        let rsa_signed = rsa_signer
            .sign_message(raw_msg, 1_700_000_000)
            .expect("sign rsa");

        let rsa_res = verify_dkim_at(dns.as_ref(), &rsa_signed, 1_700_000_010).await;
        assert_eq!(rsa_res.len(), 1);
        assert_eq!(rsa_res[0].status, DkimStatus::Pass);
        assert_eq!(rsa_res[0].algorithm, "rsa-sha256");

        // DMARC org-domain fallback + relaxed alignment + RUA event emission
        dns.add_txt(
            "_dmarc.example.com",
            vec!["v=DMARC1; p=reject; adkim=r; rua=mailto:dmarc@example.com".into()],
        );
        let dmarc = evaluate_dmarc(
            dns.as_ref(),
            "mail.example.com",
            None,
            SpfResult::None,
            &rsa_res,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            true,
        )
        .await;
        assert!(dmarc.pass);
        assert!(dmarc.dkim_aligned);
        assert!(dmarc.rua_event.is_some());

        // Strict adkim=s must fail when From is mail.example.com and d=example.com
        dns.add_txt(
            "_dmarc.example.com",
            vec!["v=DMARC1; p=reject; adkim=s; rua=mailto:dmarc@example.com".into()],
        );
        let dmarc_strict = evaluate_dmarc(
            dns.as_ref(),
            "mail.example.com",
            None,
            SpfResult::None,
            &rsa_res,
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            true,
        )
        .await;
        assert!(!dmarc_strict.pass);
        assert_eq!(dmarc_strict.applied_policy, DmarcPolicy::Reject);
    }

    #[tokio::test]
    async fn arc_chain_sign_and_verify_pass_and_tamper_fail() {
        let dns = MockDnsResolver::default();
        let key = DkimSigningKey::Ed25519(ed25519_dalek::SigningKey::generate(
            &mut rsa::rand_core::UnwrapErr(getrandom::SysRng),
        ));
        dns.add_txt(
            "arc1._domainkey.relay.example",
            vec![key.dns_txt_record().expect("txt")],
        );

        let raw =
            b"From: a@example.com\r\nTo: b@example.org\r\nSubject: Forwarded\r\n\r\nBody text\r\n";
        let sealed = sign_arc_set(
            raw,
            "relay.example",
            "arc1",
            "spf=pass",
            &key,
            1_700_000_000,
        )
        .expect("arc sign");

        assert_eq!(verify_arc(&dns, &sealed).await, ArcResult::Pass);

        let mut tampered = sealed.clone();
        tampered.extend_from_slice(b"extra");
        assert_eq!(verify_arc(&dns, &tampered).await, ArcResult::Fail);
    }

    #[tokio::test]
    async fn dnsbl_ipv4_ipv6_and_uribl_parallel_checks() {
        let dns = Arc::new(MockDnsResolver::default());
        dns.add_a(
            "42.113.0.203.zen.spamhaus.org",
            vec![Ipv4Addr::new(127, 0, 0, 2)],
        );
        dns.add_a(
            "evil-phish.example.multi.surbl.org",
            vec![Ipv4Addr::new(127, 0, 0, 64)],
        );

        let v6: Ipv6Addr = "2001:db8::1".parse().expect("v6");
        let rev6 = reverse_ipv6(v6);
        dns.add_a(
            format!("{rev6}.zen.spamhaus.org"),
            vec![Ipv4Addr::new(127, 0, 0, 2)],
        );

        let mut weights = HashMap::new();
        weights.insert("zen.spamhaus.org".into(), 6.5);

        let v4_hits = check_dnsbl_parallel(
            Arc::clone(&dns) as Arc<dyn DnsResolver>,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
            &["zen.spamhaus.org".into()],
            &weights,
        )
        .await;
        assert_eq!(v4_hits.len(), 1);
        assert!((v4_hits[0].score - 6.5).abs() < 0.01);

        let v6_hits = check_dnsbl_parallel(
            Arc::clone(&dns) as Arc<dyn DnsResolver>,
            IpAddr::V6(v6),
            &["zen.spamhaus.org".into()],
            &weights,
        )
        .await;
        assert_eq!(v6_hits.len(), 1);

        let uri_hits = check_uribl_parallel(
            dns as Arc<dyn DnsResolver>,
            &["https://evil-phish.example/login".into()],
            &["multi.surbl.org".into()],
            &HashMap::new(),
        )
        .await;
        assert_eq!(uri_hits.len(), 1);
        assert_eq!(uri_hits[0].name, "URIBL_LISTED");
    }

    #[tokio::test]
    async fn dmarc_psl_subdomain_policy_pct_sampling_and_rua_xml_report() {
        // Public Suffix List matching (2-label ccTLDs + private suffixes)
        assert_eq!(organizational_domain("mail.dept.bank.co.uk"), "bank.co.uk");
        assert_eq!(organizational_domain("sub.corp.com.bd"), "corp.com.bd");
        assert_eq!(
            organizational_domain("app.myteam.github.io"),
            "myteam.github.io"
        );

        let dns = MockDnsResolver::default();
        dns.add_txt(
            "_dmarc.corp.com.bd",
            vec!["v=DMARC1; p=reject; sp=quarantine; pct=50; rua=mailto:dmarc@corp.com.bd".into()],
        );

        // Subdomain uses sp=quarantine; sample_bucket=10 (< 50) applies quarantine
        let eval_applied = evaluate_dmarc_with_sample(
            &dns,
            "mail.corp.com.bd",
            Some("other.example"),
            SpfResult::Fail,
            &[],
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
            true,
            10,
        )
        .await;
        assert!(!eval_applied.pass);
        assert_eq!(eval_applied.policy, DmarcPolicy::Quarantine);
        assert_eq!(eval_applied.applied_policy, DmarcPolicy::Quarantine);
        assert!(!eval_applied.sampled_out);

        // sample_bucket=75 (>= 50) downgrades quarantine -> none per RFC 7489 §6.6.4
        let eval_sampled = evaluate_dmarc_with_sample(
            &dns,
            "mail.corp.com.bd",
            Some("other.example"),
            SpfResult::Fail,
            &[],
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
            true,
            75,
        )
        .await;
        assert_eq!(eval_sampled.applied_policy, DmarcPolicy::None);
        assert!(eval_sampled.sampled_out);

        // Generate RFC 7489 aggregate XML & gzip report
        let rec = eval_applied.record.clone().expect("record");
        let events: Vec<DmarcRuaEvent> = [eval_applied.rua_event, eval_sampled.rua_event]
            .into_iter()
            .flatten()
            .collect();
        let meta = RuaReportMetadata {
            org_name: "Mailox MX".into(),
            email: "postmaster@mailox.example".into(),
            report_id: "rep-2026-12-18".into(),
            begin_unix: 1_766_016_000,
            end_unix: 1_766_102_400,
        };
        let xml = generate_rua_aggregate_xml(&meta, "corp.com.bd", &rec, &events);
        assert!(xml.contains("<feedback>"));
        assert!(xml.contains("<org_name>Mailox MX</org_name>"));
        assert!(xml.contains("<sp>quarantine</sp>"));
        assert!(xml.contains("<pct>50</pct>"));
        assert!(xml.contains("<source_ip>198.51.100.9</source_ip>"));
        assert!(xml.contains("<disposition>quarantine</disposition>"));
        assert!(xml.contains("<disposition>none</disposition>"));

        let gz =
            generate_rua_aggregate_xml_gz(&meta, "corp.com.bd", &rec, &events).expect("gzip xml");
        assert!(gz.starts_with(&[0x1f, 0x8b]), "expected gzip magic header");
    }

    #[tokio::test]
    async fn bimi_dns_lookup_dmarc_precondition_url_and_svg_tiny_ps_validation() {
        let dns = MockDnsResolver::default();
        dns.add_txt(
            "_dmarc.brand.example",
            vec!["v=DMARC1; p=reject; pct=100".into()],
        );
        dns.add_txt(
            "default._bimi.brand.example",
            vec!["v=BIMI1; l=https://cdn.brand.example/logo.svg; a=https://cdn.brand.example/vmc.pem".into()],
        );
        dns.add_txt(
            "_dmarc.weak.example",
            vec!["v=DMARC1; p=none; pct=100".into()],
        );
        dns.add_txt(
            "default._bimi.weak.example",
            vec!["v=BIMI1; l=https://cdn.weak.example/logo.svg;".into()],
        );
        dns.add_txt(
            "_dmarc.badurl.example",
            vec!["v=DMARC1; p=quarantine; pct=100".into()],
        );
        dns.add_txt(
            "default._bimi.badurl.example",
            vec!["v=BIMI1; l=http://insecure.badurl.example/logo.svg;".into()],
        );

        // 1. Valid DMARC p=reject + valid BIMI record -> Pass
        let dmarc_pass = evaluate_dmarc(
            &dns,
            "mail.brand.example",
            Some("brand.example"),
            SpfResult::Pass,
            &[],
            None,
            false,
        )
        .await;
        assert!(dmarc_pass.pass);
        let bimi_ok = evaluate_bimi(&dns, "mail.brand.example", None, &dmarc_pass, true).await;
        assert_eq!(bimi_ok.status, BimiStatus::Pass);
        assert_eq!(bimi_ok.domain, "brand.example");

        // 2. DMARC p=none fails precondition -> Skipped
        let dmarc_none = evaluate_dmarc(
            &dns,
            "weak.example",
            Some("weak.example"),
            SpfResult::Pass,
            &[],
            None,
            false,
        )
        .await;
        let bimi_skip = evaluate_bimi(&dns, "weak.example", None, &dmarc_none, false).await;
        assert_eq!(bimi_skip.status, BimiStatus::Skipped);

        // 3. Non-HTTPS logo URL -> Fail
        let dmarc_q = evaluate_dmarc(
            &dns,
            "badurl.example",
            Some("badurl.example"),
            SpfResult::Pass,
            &[],
            None,
            false,
        )
        .await;
        let bimi_bad = evaluate_bimi(&dns, "badurl.example", None, &dmarc_q, false).await;
        assert_eq!(bimi_bad.status, BimiStatus::Fail);

        // 4. SVG Tiny PS profile validator
        let good_svg = r#"<svg version="1.2" baseProfile="tiny-ps" xmlns="http://www.w3.org/2000/svg"><title>Brand</title><rect width="10" height="10"/></svg>"#;
        assert!(validate_svg_tiny_ps(good_svg).is_ok());
        let bad_svg = r#"<svg version="1.2" baseProfile="tiny-ps"><title>X</title><script>alert(1)</script></svg>"#;
        assert!(validate_svg_tiny_ps(bad_svg).is_err());

        // 5. Selector header parser
        assert_eq!(
            parse_bimi_selector_header("v=BIMI1; s=brand2026;").as_deref(),
            Some("brand2026")
        );
    }
}
