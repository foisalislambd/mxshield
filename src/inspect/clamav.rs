//! Async `ClamAV` (`clamd`) client supporting TCP and Unix domain sockets,
//! `PING`, `VERSION`, multi-chunk `INSTREAM` scanning, and configurable fail-open/fail-closed policy.

use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::core::config::ClamAvConfig;
use crate::core::{MxShieldError, Rule, ScanContext, SymbolHit};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;

const INSTREAM_CHUNK_BYTES: usize = 8192;

/// Outcome of scanning a byte stream against a `ClamAV` (clamd) daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamAvVerdict {
    Clean,
    Infected(String),
}

/// Transport endpoint for connecting to `clamd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamAvEndpoint {
    Tcp(String),
    #[cfg(unix)]
    Unix(PathBuf),
}

enum ClamStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl AsyncRead for ClamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Async TCP & Unix-socket client for `ClamAV` clamd (`PING`, `VERSION`, and `INSTREAM` commands).
#[derive(Debug, Clone)]
pub struct ClamAvClient {
    endpoint: ClamAvEndpoint,
    timeout: Duration,
}

impl ClamAvClient {
    /// Create a new TCP `ClamAV` client targeting host:port (e.g. `127.0.0.1:3310`).
    pub fn new(address: impl Into<String>, timeout: Duration) -> Self {
        Self {
            endpoint: ClamAvEndpoint::Tcp(address.into()),
            timeout,
        }
    }

    /// Create a new Unix domain socket `ClamAV` client (e.g. `/run/clamav/clamd.ctl`).
    #[cfg(unix)]
    pub fn new_unix(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            endpoint: ClamAvEndpoint::Unix(socket_path.into()),
            timeout,
        }
    }

    /// Construct a `ClamAvClient` from `ClamAvConfig` (preferring `unix_socket` when set).
    pub fn from_config(config: &ClamAvConfig) -> Self {
        let timeout = Duration::from_millis(config.timeout_ms);
        #[cfg(unix)]
        if let Some(ref sock) = config.unix_socket {
            if !sock.trim().is_empty() {
                return Self::new_unix(sock.clone(), timeout);
            }
        }
        Self::new(config.address.clone(), timeout)
    }

    async fn connect(&self) -> Result<ClamStream, MxShieldError> {
        match &self.endpoint {
            ClamAvEndpoint::Tcp(addr) => {
                let stream = tokio::time::timeout(self.timeout, TcpStream::connect(addr))
                    .await
                    .map_err(|_| MxShieldError::Scanner("clamd TCP connect timed out".into()))?
                    .map_err(|err| MxShieldError::Scanner(err.to_string()))?;
                Ok(ClamStream::Tcp(stream))
            }
            #[cfg(unix)]
            ClamAvEndpoint::Unix(path) => {
                let stream = tokio::time::timeout(self.timeout, UnixStream::connect(path))
                    .await
                    .map_err(|_| MxShieldError::Scanner("clamd Unix connect timed out".into()))?
                    .map_err(|err| MxShieldError::Scanner(err.to_string()))?;
                Ok(ClamStream::Unix(stream))
            }
        }
    }

    /// Send a `PING` command and expect `PONG`.
    pub async fn ping(&self) -> Result<bool, MxShieldError> {
        let mut stream = self.connect().await?;

        tokio::time::timeout(self.timeout, stream.write_all(b"zPING\0"))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd ping write timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(self.timeout, stream.read(&mut buf))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd ping read timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let reply = String::from_utf8_lossy(&buf[..n]);
        Ok(reply.trim_matches(['\0', '\r', '\n', ' ']) == "PONG")
    }

    /// Query the remote `clamd` daemon version string (`zVERSION\0`).
    pub async fn version(&self) -> Result<String, MxShieldError> {
        let mut stream = self.connect().await?;

        tokio::time::timeout(self.timeout, stream.write_all(b"zVERSION\0"))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd version write timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let mut buf = Vec::new();
        tokio::time::timeout(self.timeout, stream.read_to_end(&mut buf))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd version read timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let reply = String::from_utf8_lossy(&buf)
            .trim_matches(['\0', '\r', '\n', ' '])
            .to_string();
        if reply.is_empty() {
            return Err(MxShieldError::Scanner("empty clamd VERSION reply".into()));
        }
        Ok(reply)
    }

    /// Stream payload bytes to clamd using the multi-chunk `INSTREAM` protocol.
    pub async fn scan_bytes(&self, payload: &[u8]) -> Result<ClamAvVerdict, MxShieldError> {
        let mut stream = self.connect().await?;

        tokio::time::timeout(self.timeout, stream.write_all(b"zINSTREAM\0"))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd INSTREAM header write timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        for chunk in payload.chunks(INSTREAM_CHUNK_BYTES) {
            let len_be = (chunk.len() as u32).to_be_bytes();
            tokio::time::timeout(self.timeout, async {
                stream.write_all(&len_be).await?;
                stream.write_all(chunk).await
            })
            .await
            .map_err(|_| MxShieldError::Scanner("clamd INSTREAM chunk write timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;
        }
        // Zero-length terminator chunk
        tokio::time::timeout(self.timeout, async {
            stream.write_all(&0u32.to_be_bytes()).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| MxShieldError::Scanner("clamd INSTREAM terminator write timed out".into()))?
        .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let mut reply_buf = Vec::new();
        tokio::time::timeout(self.timeout, stream.read_to_end(&mut reply_buf))
            .await
            .map_err(|_| MxShieldError::Scanner("clamd scan read timed out".into()))?
            .map_err(|err| MxShieldError::Scanner(err.to_string()))?;

        let reply = String::from_utf8_lossy(&reply_buf)
            .trim_matches(['\0', '\r', '\n', ' '])
            .to_string();

        if reply.ends_with("OK") {
            Ok(ClamAvVerdict::Clean)
        } else if let Some(sig) = reply
            .strip_prefix("stream:")
            .and_then(|s| s.strip_suffix("FOUND"))
        {
            Ok(ClamAvVerdict::Infected(sig.trim().to_string()))
        } else {
            Err(MxShieldError::Scanner(format!(
                "unexpected clamd response: {reply}"
            )))
        }
    }
}

/// Optional `ScoringEngine` Rule that forwards raw messages to clamd with configurable
/// fail-open vs fail-closed error handling.
#[derive(Debug)]
pub struct ClamAvRule {
    config: ClamAvConfig,
    client: ClamAvClient,
}

impl ClamAvRule {
    /// Construct a `ClamAvRule` from configuration.
    pub fn new(config: ClamAvConfig) -> Self {
        let client = ClamAvClient::from_config(&config);
        Self { config, client }
    }
}

#[async_trait]
impl Rule for ClamAvRule {
    fn name(&self) -> &'static str {
        "clamav"
    }

    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }
        match self.client.scan_bytes(&ctx.raw_message).await {
            Ok(ClamAvVerdict::Clean) => Ok(Vec::new()),
            Ok(ClamAvVerdict::Infected(sig)) => Ok(vec![SymbolHit::new(
                "CLAMAV_VIRUS",
                20.0,
                "ClamAV detected malware in message",
            )
            .with_option(sig)]),
            Err(err) => {
                tracing::warn!(error = %err, fail_closed = self.config.fail_closed, "clamav scan failed");
                if self.config.fail_closed {
                    Ok(vec![SymbolHit::new(
                        "CLAMAV_SCAN_FAILED",
                        10.0,
                        format!("ClamAV scan failed under fail-closed policy: {err}"),
                    )])
                } else {
                    Ok(vec![SymbolHit::new(
                        "CLAMAV_FAIL_OPEN",
                        0.0,
                        format!("ClamAV unreachable under fail-open policy: {err}"),
                    )])
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// Standard EICAR anti-malware test string (not a real virus).
    pub(crate) const EICAR: &[u8] =
        br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    /// Minimal mock clamd speaking zPING / zINSTREAM: reports FOUND when
    /// the streamed payload contains the EICAR string, OK otherwise.
    /// This proves the wire protocol; the real-daemon EICAR proof runs in
    /// CI against the official ClamAV image (tests/clamav_eicar.rs).
    async fn spawn_mock_clamd() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut header = Vec::new();
                    let mut byte = [0u8; 1];
                    loop {
                        match stream.read(&mut byte).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {
                                if byte[0] == 0 {
                                    break;
                                }
                                header.push(byte[0]);
                            }
                        }
                    }
                    if header == b"zPING" {
                        let _ = stream.write_all(b"PONG\0").await;
                        return;
                    }
                    if header != b"zINSTREAM" {
                        let _ = stream.write_all(b"UNKNOWN COMMAND\0").await;
                        return;
                    }
                    let mut payload = Vec::new();
                    loop {
                        let mut len_buf = [0u8; 4];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            return;
                        }
                        let len = u32::from_be_bytes(len_buf) as usize;
                        if len == 0 {
                            break;
                        }
                        let mut chunk = vec![0u8; len];
                        if stream.read_exact(&mut chunk).await.is_err() {
                            return;
                        }
                        payload.extend_from_slice(&chunk);
                    }
                    let infected = payload.windows(EICAR.len()).any(|window| window == EICAR);
                    let reply: &[u8] = if infected {
                        b"stream: Win.Test.EICAR_HDB-1 FOUND\0"
                    } else {
                        b"stream: OK\0"
                    };
                    let _ = stream.write_all(reply).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn clamav_instream_eicar_infected_clean_ok_and_rule_rejects() {
        let addr = spawn_mock_clamd().await;
        let client = ClamAvClient::new(addr.clone(), Duration::from_secs(5));
        assert!(client.ping().await.expect("ping"));
        assert_eq!(
            client.scan_bytes(b"hello clean mail").await.expect("clean"),
            ClamAvVerdict::Clean
        );
        let mut mail = b"From: a@evil.example\r\nSubject: hi\r\n\r\n".to_vec();
        mail.extend_from_slice(EICAR);
        assert_eq!(
            client.scan_bytes(&mail).await.expect("eicar"),
            ClamAvVerdict::Infected("Win.Test.EICAR_HDB-1".into())
        );

        // The scoring rule turns an infected verdict into CLAMAV_VIRUS.
        let rule = ClamAvRule::new(ClamAvConfig {
            enabled: true,
            address: addr,
            ..ClamAvConfig::default()
        });
        let ctx = ScanContext::from_raw(mail).expect("ctx");
        let hits = rule.evaluate(&ctx).await.expect("eval");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "CLAMAV_VIRUS");
        assert_eq!(hits[0].options, vec!["Win.Test.EICAR_HDB-1".to_string()]);
    }

    #[tokio::test]
    async fn clamav_unreachable_fail_open_vs_fail_closed() {
        // Bind then drop to get a definitely-closed port.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        drop(listener);
        let ctx = ScanContext::from_raw(b"Subject: hi\r\n\r\nbody".to_vec()).expect("ctx");

        let open = ClamAvRule::new(ClamAvConfig {
            enabled: true,
            address: addr.clone(),
            timeout_ms: 1000,
            fail_closed: false,
            ..ClamAvConfig::default()
        });
        let hits = open.evaluate(&ctx).await.expect("eval");
        assert_eq!(hits[0].name, "CLAMAV_FAIL_OPEN");
        assert_eq!(hits[0].score, 0.0);

        let closed = ClamAvRule::new(ClamAvConfig {
            enabled: true,
            address: addr,
            timeout_ms: 1000,
            fail_closed: true,
            ..ClamAvConfig::default()
        });
        let hits = closed.evaluate(&ctx).await.expect("eval");
        assert_eq!(hits[0].name, "CLAMAV_SCAN_FAILED");
    }
}
