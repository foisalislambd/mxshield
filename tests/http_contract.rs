//! HTTP contract tests: raw vs JSON-envelope scan, Rspamd learn aliases,
//! GTUBE, DMARC p=reject/p=quarantine enforcement, quarantine store API.

use std::sync::Arc;

use mxshield::auth::MockDnsResolver;
use mxshield::core::MxShieldConfig;
use mxshield::server::{build_app_state, build_router};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const GTUBE: &str = "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X";

fn test_config() -> MxShieldConfig {
    let mut cfg = MxShieldConfig::default();
    cfg.auth.dnsbl_zones.clear();
    cfg.auth.surbl_zones.clear();
    cfg.auth.check_bimi = false;
    cfg.bayes.min_learns = 1;
    cfg.guard.enabled = false;
    cfg
}

async fn spawn(cfg: MxShieldConfig, dns: MockDnsResolver) -> std::net::SocketAddr {
    let state = build_app_state(cfg, Some(Arc::new(dns))).expect("state");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let router = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

async fn request(addr: std::net::SocketAddr, method: &str, path: &str, body: &str) -> String {
    request_ct(addr, method, path, body, "text/plain").await
}

async fn request_ct(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    content_type: &str,
) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.expect("write");
    stream.shutdown().await.expect("shutdown");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read");
    String::from_utf8_lossy(&resp).into_owned()
}

fn clean_msg() -> String {
    "From: alice@corp.org\r\nTo: u@me.org\r\nSubject: Sprint Notes\r\nDate: Fri, 18 Dec 2026 10:00:00 +0000\r\nMessage-ID: <h1@corp.org>\r\n\r\nQuarterly architecture review meeting minutes.\r\n".to_string()
}

#[tokio::test]
async fn scan_accepts_raw_and_json_envelope_and_rejects_bare_json() {
    let addr = spawn(test_config(), MockDnsResolver::default()).await;
    let msg = clean_msg();

    // Raw RFC 5322 (documented primary contract).
    let resp = request(addr, "POST", "/v1/scan", &msg).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("\"action\":\"accept\""), "{resp}");
    assert!(resp.contains("\"reason\""), "{resp}");

    // mxwire JSON envelope (raw_message_base64 + envelope fields).
    let b64 = base64_encode(msg.as_bytes());
    let envelope = format!(
        r#"{{"client_ip":"203.0.113.9","helo_domain":"mail.corp.org","mail_from":"alice@corp.org","rcpt_to":["u@me.org"],"auth_user":null,"tls_active":true,"raw_message_base64":"{b64}"}}"#
    );
    let resp = request_ct(addr, "POST", "/v1/scan", &envelope, "application/json").await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("\"action\":\"accept\""), "{resp}");

    // raw_base64 alias.
    let envelope = format!(r#"{{"raw_base64":"{b64}"}}"#);
    let resp = request_ct(addr, "POST", "/v1/scan", &envelope, "application/json").await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

    // JSON without a raw message must 400, never be scanned as mail.
    let resp = request_ct(
        addr,
        "POST",
        "/v1/scan",
        r#"{"client_ip":"203.0.113.9"}"#,
        "application/json",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    assert!(resp.contains("raw_base64"), "{resp}");

    // Empty body 400s too.
    let resp = request(addr, "POST", "/v1/scan", "").await;
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
}

#[tokio::test]
async fn gtube_is_rejected_raw_and_enveloped() {
    let addr = spawn(test_config(), MockDnsResolver::default()).await;
    let msg = format!(
        "From: test@example.org\r\nTo: u@me.org\r\nSubject: GTUBE test\r\nDate: Fri, 18 Dec 2026 10:00:00 +0000\r\nMessage-ID: <gtube@example.org>\r\n\r\n{GTUBE}\r\n"
    );
    let resp = request(addr, "POST", "/v1/scan", &msg).await;
    assert!(resp.contains("\"action\":\"reject\""), "{resp}");
    assert!(resp.contains("GTUBE"), "{resp}");
    assert!(resp.contains("\"smtp_code\":550"), "{resp}");

    let envelope = format!(r#"{{"raw_base64":"{}"}}"#, base64_encode(msg.as_bytes()));
    let resp = request_ct(addr, "POST", "/v1/scan", &envelope, "application/json").await;
    assert!(resp.contains("\"action\":\"reject\""), "{resp}");
}

#[tokio::test]
async fn dmarc_reject_and_quarantine_policies_are_enforced() {
    let dns = MockDnsResolver::default();
    dns.add_txt("_dmarc.reject.example", vec!["v=DMARC1; p=reject".into()]);
    dns.add_txt("_dmarc.quar.example", vec!["v=DMARC1; p=quarantine".into()]);
    // SPF hard-fail for both senders so DMARC alignment fails.
    dns.add_txt("reject.example", vec!["v=spf1 -all".into()]);
    dns.add_txt("quar.example", vec!["v=spf1 -all".into()]);
    let addr = spawn(test_config(), dns).await;

    for (domain, action) in [("reject.example", "reject"), ("quar.example", "quarantine")] {
        let msg = format!(
            "From: ceo@{domain}\r\nTo: u@me.org\r\nSubject: Wire transfer\r\nDate: Fri, 18 Dec 2026 10:00:00 +0000\r\nMessage-ID: <x@{domain}>\r\n\r\nPlease process this payment today.\r\n"
        );
        let envelope = format!(
            r#"{{"client_ip":"203.0.113.66","mail_from":"ceo@{domain}","rcpt_to":["u@me.org"],"raw_base64":"{}"}}"#,
            base64_encode(msg.as_bytes())
        );
        let resp = request_ct(addr, "POST", "/v1/scan", &envelope, "application/json").await;
        assert!(
            resp.contains(&format!("\"action\":\"{action}\"")),
            "{domain} expected {action}: {resp}"
        );
        assert!(resp.contains("DMARC_POLICY_"), "{resp}");
        if action == "quarantine" {
            assert!(resp.contains("\"quarantine_id\""), "{resp}");
        }
    }

    // The quarantined message is listable and releasable with raw payload.
    let resp = request(addr, "GET", "/v1/quarantine", "").await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("quar.example"), "{resp}");
    let id = extract_json_string(&resp, "\"id\":\"").expect("quarantine id");
    let resp = request(addr, "POST", &format!("/v1/quarantine/{id}/release"), "").await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("\"released\":true"), "{resp}");
    assert!(resp.contains("\"raw_base64\""), "{resp}");
    // Release is idempotent; delete then removes it.
    let resp = request(addr, "POST", &format!("/v1/quarantine/{id}/release"), "").await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    let resp = request(addr, "DELETE", &format!("/v1/quarantine/{id}"), "").await;
    assert!(resp.contains("\"deleted\":true"), "{resp}");
    let resp = request(addr, "GET", &format!("/v1/quarantine/{id}"), "").await;
    assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
}

#[tokio::test]
async fn learnspam_learnham_aliases_and_api_token() {
    let mut cfg = test_config();
    cfg.server.api_token = Some("test-token".into());
    let addr = spawn(cfg, MockDnsResolver::default()).await;
    let msg = clean_msg();

    // Without token: 401 on learn + quarantine.
    let resp = request(addr, "POST", "/learnspam", &msg).await;
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
    let resp = request(addr, "GET", "/v1/quarantine", "").await;
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");

    // With token via raw request including Authorization header.
    for path in ["/learnspam", "/learnham", "/v1/learn/spam", "/v1/learn/ham"] {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer test-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
            msg.len()
        );
        stream.write_all(req.as_bytes()).await.expect("write");
        stream.shutdown().await.expect("shutdown");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("read");
        let resp = String::from_utf8_lossy(&resp).into_owned();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{path}: {resp}");
        assert!(resp.contains("\"learned\""), "{path}: {resp}");
    }
}

fn extract_json_string(haystack: &str, marker: &str) -> Option<String> {
    let start = haystack.find(marker)? + marker.len();
    let rest = &haystack[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

// Minimal base64 encoder (avoids a dev-dependency just for tests).
fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}
