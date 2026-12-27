//! Parity proofs over the real HTTP daemon wiring: greylisting,
//! per-user/domain settings + custom rules enforced in scan, and
//! quarantine release/learn-spam Bayes training.

use std::fmt::Write as _;
use std::sync::Arc;

use mxshield::auth::MockDnsResolver;
use mxshield::core::MxShieldConfig;
use mxshield::server::{build_app_state, build_router};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn test_config() -> MxShieldConfig {
    let mut cfg = MxShieldConfig::default();
    cfg.auth.dnsbl_zones.clear();
    cfg.auth.surbl_zones.clear();
    cfg.auth.check_bimi = false;
    cfg.bayes.min_learns = 1;
    cfg.guard.enabled = false;
    cfg
}

async fn spawn(cfg: MxShieldConfig) -> std::net::SocketAddr {
    let state = build_app_state(cfg, Some(Arc::new(MockDnsResolver::default()))).expect("state");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });
    addr
}

async fn request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        let _ = write!(req, "{k}: {v}\r\n");
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.expect("write");
    stream.shutdown().await.expect("shutdown");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read");
    String::from_utf8_lossy(&resp).into_owned()
}

fn msg(from: &str, to: &str, subject: &str) -> String {
    format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: Fri, 18 Dec 2026 10:00:00 +0000\r\nMessage-ID: <{}@corp.org>\r\n\r\nQuarterly architecture review meeting minutes and status.\r\n",
        subject.replace(' ', "-")
    )
}

fn quarantine_id(resp: &str) -> String {
    let marker = "\"quarantine_id\":\"";
    let start = resp.find(marker).expect("quarantine_id present") + marker.len();
    let rest = &resp[start..];
    rest[..rest.find('"').expect("closing quote")].to_string()
}

#[tokio::test]
async fn greylist_daemon_defers_unknown_triplet_then_passes() {
    let mut cfg = test_config();
    cfg.guard.enabled = true;
    cfg.guard.greylist_delay_secs = 1;
    cfg.guard.allow_ips.clear();
    let addr = spawn(cfg).await;
    let body = msg("alice@partner.org", "u@me.org", "Sprint Notes");
    let headers = [
        ("IP", "198.51.100.10"),
        ("From", "alice@partner.org"),
        ("Rcpt", "u@me.org"),
    ];

    // First contact from an unknown triplet: greylisted by the daemon.
    let resp = request(addr, "POST", "/v1/scan", &headers, &body).await;
    assert!(resp.contains("\"action\":\"greylist\""), "{resp}");
    assert!(resp.contains("GUARD_GREYLIST_DEFER"), "{resp}");

    // Immediate retry is still deferred.
    let resp = request(addr, "POST", "/v1/scan", &headers, &body).await;
    assert!(resp.contains("\"action\":\"greylist\""), "{resp}");

    // After the delay the same triplet passes.
    tokio::time::sleep(std::time::Duration::from_millis(1150)).await;
    let resp = request(addr, "POST", "/v1/scan", &headers, &body).await;
    assert!(!resp.contains("\"action\":\"greylist\""), "{resp}");
    assert!(!resp.contains("GUARD_GREYLIST_DEFER"), "{resp}");

    // Authenticated submission is never greylisted, even first contact.
    let body2 = msg("bob@partner.org", "u@me.org", "Hello Again");
    let headers2 = [
        ("IP", "198.51.100.77"),
        ("From", "bob@partner.org"),
        ("Rcpt", "u@me.org"),
        ("User", "u@me.org"),
    ];
    let resp = request(addr, "POST", "/v1/scan", &headers2, &body2).await;
    assert!(!resp.contains("GUARD_GREYLIST_DEFER"), "{resp}");
}

#[tokio::test]
async fn settings_api_custom_rules_and_domain_block_enforced_in_scan() {
    let addr = spawn(test_config()).await;

    // Per-user custom rule via API: subject match forces quarantine.
    let put = request(
        addr,
        "PUT",
        "/v1/settings/users/alice@me.org",
        &[("Content-Type", "application/json")],
        r#"{"custom_rules":[{"name":"wire","field":"subject","contains":"wire transfer","score":7.0,"action":"quarantine"}]}"#,
    )
    .await;
    assert!(put.starts_with("HTTP/1.1 200"), "{put}");

    let body = msg("stranger@corp.org", "alice@me.org", "Wire Transfer Urgent");
    let headers = [("From", "stranger@corp.org"), ("Rcpt", "alice@me.org")];
    let resp = request(addr, "POST", "/v1/scan", &headers, &body).await;
    assert!(resp.contains("\"action\":\"quarantine\""), "{resp}");
    assert!(resp.contains("CUSTOM_RULE_WIRE"), "{resp}");
    assert!(
        resp.contains("\"settings_scope\":\"user:alice@me.org\""),
        "{resp}"
    );

    // Same mail to another user: Alice's rule does not apply.
    let body_bob = msg("stranger@corp.org", "bob@me.org", "Wire Transfer Urgent");
    let headers_bob = [("From", "stranger@corp.org"), ("Rcpt", "bob@me.org")];
    let resp = request(addr, "POST", "/v1/scan", &headers_bob, &body_bob).await;
    assert!(!resp.contains("CUSTOM_RULE_WIRE"), "{resp}");
    assert!(!resp.contains("\"action\":\"quarantine\""), "{resp}");

    // Per-domain block list via API.
    let put = request(
        addr,
        "PUT",
        "/v1/settings/domains/me.org",
        &[("Content-Type", "application/json")],
        r#"{"block_domains":["evil.example"]}"#,
    )
    .await;
    assert!(put.starts_with("HTTP/1.1 200"), "{put}");
    let body_evil = msg("x@evil.example", "carol@me.org", "Hello");
    let headers_evil = [("From", "x@evil.example"), ("Rcpt", "carol@me.org")];
    let resp = request(addr, "POST", "/v1/scan", &headers_evil, &body_evil).await;
    assert!(resp.contains("\"action\":\"reject\""), "{resp}");
    assert!(resp.contains("USER_BLOCKLIST"), "{resp}");
    assert!(
        resp.contains("\"settings_scope\":\"domain:me.org\""),
        "{resp}"
    );

    // Invalid settings are rejected, not silently stored.
    let bad = request(
        addr,
        "PUT",
        "/v1/settings/users/alice@me.org",
        &[("Content-Type", "application/json")],
        r#"{"thresholds":{"reject":1.0,"quarantine":9.0}}"#,
    )
    .await;
    assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");

    // Deleting the user settings removes enforcement (domain settings
    // still resolve, but they carry no custom rule).
    let del = request(addr, "DELETE", "/v1/settings/users/alice@me.org", &[], "").await;
    assert!(del.contains("\"deleted\":true"), "{del}");
    let resp = request(addr, "POST", "/v1/scan", &headers, &body).await;
    assert!(!resp.contains("CUSTOM_RULE_WIRE"), "{resp}");
}

#[tokio::test]
async fn quarantine_release_trains_ham_once_and_learn_spam_trains_and_deletes() {
    let addr = spawn(test_config()).await;
    // Custom rule quarantines Alice's mail so we get held items.
    let put = request(
        addr,
        "PUT",
        "/v1/settings/users/alice@me.org",
        &[("Content-Type", "application/json")],
        r#"{"custom_rules":[{"name":"hold","field":"subject","contains":"holdme","score":7.0,"action":"quarantine"}]}"#,
    )
    .await;
    assert!(put.starts_with("HTTP/1.1 200"), "{put}");
    let headers = [("From", "stranger@corp.org"), ("Rcpt", "alice@me.org")];

    let body = msg("stranger@corp.org", "alice@me.org", "holdme one");
    let resp = request(addr, "POST", "/v1/scan", &headers, &body).await;
    let id = quarantine_id(&resp);

    // First release trains Bayes ham for the recipient.
    let rel = request(
        addr,
        "POST",
        &format!("/v1/quarantine/{id}/release"),
        &[],
        "",
    )
    .await;
    assert!(rel.contains("\"bayes_trained\":\"ham\""), "{rel}");
    assert!(rel.contains("alice@me.org"), "{rel}");
    assert!(rel.contains("\"released\":true"), "{rel}");

    // Second release is idempotent and does not retrain.
    let rel2 = request(
        addr,
        "POST",
        &format!("/v1/quarantine/{id}/release"),
        &[],
        "",
    )
    .await;
    assert!(!rel2.contains("bayes_trained"), "{rel2}");

    let stats = request(addr, "GET", "/v1/stats", &[], "").await;
    assert!(stats.contains("\"learn_ham_total\":1"), "{stats}");

    // A second held message confirmed as spam: trains spam, deletes item.
    let body2 = msg("stranger@corp.org", "alice@me.org", "holdme two");
    let resp = request(addr, "POST", "/v1/scan", &headers, &body2).await;
    let id2 = quarantine_id(&resp);
    let learn = request(
        addr,
        "POST",
        &format!("/v1/quarantine/{id2}/learn-spam"),
        &[],
        "",
    )
    .await;
    assert!(learn.contains("\"learned\":\"spam\""), "{learn}");
    assert!(learn.contains("\"deleted\":true"), "{learn}");
    let gone = request(addr, "GET", &format!("/v1/quarantine/{id2}"), &[], "").await;
    assert!(gone.starts_with("HTTP/1.1 404"), "{gone}");
    let stats = request(addr, "GET", "/v1/stats", &[], "").await;
    assert!(stats.contains("\"learn_spam_total\":1"), "{stats}");
}
