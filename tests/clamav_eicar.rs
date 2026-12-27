//! Real-daemon ClamAV EICAR proof. Ignored by default; CI runs it with a
//! live `clamav/clamav` service and MXSHIELD_TEST_CLAMAV_ADDR set
//! (see .github/workflows/ci.yml, job `clamav-eicar`).

use std::time::Duration;

use mxshield::inspect::{ClamAvClient, ClamAvVerdict};

const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

#[tokio::test]
#[ignore = "needs a live clamd; set MXSHIELD_TEST_CLAMAV_ADDR"]
async fn real_clamd_detects_eicar_and_passes_clean() {
    // Other ignored-test jobs (Valkey) run every ignored test; without a
    // clamd address this one has nothing to prove and skips. The
    // clamav-eicar CI job sets the address and fails if clamd is down.
    let Ok(addr) = std::env::var("MXSHIELD_TEST_CLAMAV_ADDR") else {
        eprintln!("MXSHIELD_TEST_CLAMAV_ADDR unset; skipping real clamd EICAR test");
        return;
    };
    let client = ClamAvClient::new(addr, Duration::from_secs(30));

    // clamd can take minutes to load signatures on first start.
    let mut ready = false;
    for _ in 0..60 {
        if matches!(client.ping().await, Ok(true)) {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    assert!(ready, "clamd never answered PING with PONG");

    let mut mail = b"From: a@evil.example\r\nSubject: hi\r\n\r\n".to_vec();
    mail.extend_from_slice(EICAR);
    match client.scan_bytes(&mail).await.expect("eicar scan") {
        ClamAvVerdict::Infected(sig) => {
            assert!(
                sig.to_ascii_uppercase().contains("EICAR"),
                "unexpected signature: {sig}"
            );
        }
        ClamAvVerdict::Clean => panic!("real clamd missed the EICAR test file"),
    }
    assert_eq!(
        client
            .scan_bytes(b"From: a@corp.org\r\nSubject: notes\r\n\r\nhello team")
            .await
            .expect("clean scan"),
        ClamAvVerdict::Clean
    );
}
