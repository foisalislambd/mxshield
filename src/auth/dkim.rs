//! DKIM (RFC 6376) verification and signing with RSA-SHA256 (RFC 8301) and
//! Ed25519-SHA256 (RFC 8463), plus the shared canonicalization primitives that the
//! ARC (RFC 8617) implementation builds upon.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::{DecodePublicKey, EncodePublicKey};
use rsa::{Pkcs1v15Sign, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::dns::DnsResolver;

/// Maximum number of DKIM-Signature headers evaluated per message (DoS guard).
pub const MAX_DKIM_SIGNATURES: usize = 8;
/// Minimum accepted RSA modulus size in bits (RFC 8301 §3.2).
pub const MIN_RSA_BITS: usize = 1024;
/// Allowed clock skew in seconds for the `t=` tag.
pub const CLOCK_SKEW_SECS: u64 = 300;

/// A raw, unmodified header field as it appeared on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHeader {
    /// Header field name (original case).
    pub name: String,
    /// Raw value after the colon, including folding whitespace and CRLFs.
    pub value: String,
}

impl RawHeader {
    /// Whether the header name matches `name` case-insensitively.
    pub fn is(&self, name: &str) -> bool {
        self.name.trim().eq_ignore_ascii_case(name)
    }
}

/// Header / body canonicalization algorithm (RFC 6376 §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Canonicalization {
    Simple,
    Relaxed,
}

impl Canonicalization {
    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "simple" => Some(Self::Simple),
            "relaxed" => Some(Self::Relaxed),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Relaxed => "relaxed",
        }
    }
}

/// Signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SigningAlgorithm {
    #[serde(rename = "rsa-sha256")]
    RsaSha256,
    #[serde(rename = "ed25519-sha256")]
    Ed25519Sha256,
}

impl SigningAlgorithm {
    /// Parse the `a=` tag value.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rsa-sha256" => Some(Self::RsaSha256),
            "ed25519-sha256" => Some(Self::Ed25519Sha256),
            _ => None,
        }
    }

    /// Canonical tag string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RsaSha256 => "rsa-sha256",
            Self::Ed25519Sha256 => "ed25519-sha256",
        }
    }
}

/// Outcome category of a single DKIM signature verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DkimStatus {
    Pass,
    Fail,
    Neutral,
    TempError,
    PermError,
}

/// Detailed result for one DKIM-Signature header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkimResult {
    pub status: DkimStatus,
    /// Signing domain (`d=`).
    pub domain: String,
    /// Selector (`s=`).
    pub selector: String,
    /// Algorithm tag as found in the signature.
    pub algorithm: String,
    /// Human-readable failure reason.
    pub reason: Option<String>,
}

impl DkimResult {
    fn new(
        status: DkimStatus,
        domain: &str,
        selector: &str,
        alg: &str,
        reason: Option<&str>,
    ) -> Self {
        Self {
            status,
            domain: domain.to_ascii_lowercase(),
            selector: selector.to_string(),
            algorithm: alg.to_string(),
            reason: reason.map(str::to_string),
        }
    }
}

/// Public key fetched from a `<selector>._domainkey.<domain>` TXT record.
#[derive(Debug, Clone)]
pub enum DkimPublicKey {
    Rsa(PublicKey),
    Ed25519(ed25519_dalek::VerifyingKey),
}

/// Parsed DKIM key record (RFC 6376 §3.6.1).
#[derive(Debug, Clone)]
pub struct DkimKeyRecord {
    pub key: Option<DkimPublicKey>,
    /// `t=s` strict flag: AUID domain must equal SDID exactly.
    pub strict: bool,
    /// `t=y` testing flag.
    pub testing: bool,
}

/// Errors produced while fetching or parsing a key record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    Temp(String),
    Perm(String),
}

// ---------------------------------------------------------------------------
// Message splitting & canonicalization
// ---------------------------------------------------------------------------

/// Split a raw RFC 5322 message into raw header fields and the body (normalized to CRLF).
pub fn split_message(raw: &[u8]) -> (Vec<RawHeader>, Vec<u8>) {
    let mut headers: Vec<RawHeader> = Vec::new();
    let mut pos = 0usize;
    let len = raw.len();
    let mut body_start = len;

    while pos < len {
        let line_end = raw[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(len, |i| pos + i);
        let mut line = &raw[pos..line_end];
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        let next = (line_end + 1).min(len);
        if line.is_empty() {
            body_start = next;
            break;
        }
        let text = String::from_utf8_lossy(line);
        if (line[0] == b' ' || line[0] == b'\t') && !headers.is_empty() {
            if let Some(last) = headers.last_mut() {
                last.value.push_str("\r\n");
                last.value.push_str(&text);
            }
        } else if let Some((name, value)) = text.split_once(':') {
            headers.push(RawHeader {
                name: name.to_string(),
                value: value.to_string(),
            });
        }
        pos = next;
        if pos >= len {
            body_start = len;
        }
    }

    let body = normalize_crlf(&raw[body_start.min(len)..]);
    (headers, body)
}

/// Convert bare LF line endings to CRLF.
pub fn normalize_crlf(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + input.len() / 32);
    let mut prev = 0u8;
    for &b in input {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

fn is_wsp(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// Canonicalize a single header field (output includes trailing CRLF).
pub fn canonicalize_header(h: &RawHeader, canon: Canonicalization) -> String {
    match canon {
        Canonicalization::Simple => format!("{}:{}\r\n", h.name, h.value),
        Canonicalization::Relaxed => {
            let name = h.name.trim().to_ascii_lowercase();
            let unfolded: String = h
                .value
                .chars()
                .filter(|&c| c != '\r' && c != '\n')
                .collect();
            let mut value = String::with_capacity(unfolded.len());
            let mut in_ws = false;
            for c in unfolded.chars() {
                if c == ' ' || c == '\t' {
                    in_ws = true;
                } else {
                    if in_ws && !value.is_empty() {
                        value.push(' ');
                    }
                    in_ws = false;
                    value.push(c);
                }
            }
            format!("{name}:{value}\r\n")
        }
    }
}

/// Canonicalize a (CRLF-normalized) body per RFC 6376 §3.4.3 / §3.4.4.
pub fn canonicalize_body(body: &[u8], canon: Canonicalization) -> Vec<u8> {
    let body = normalize_crlf(body);
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i + 1 < body.len() + 1 {
        if i + 1 < body.len() && body[i] == b'\r' && body[i + 1] == b'\n' {
            lines.push(body[start..i].to_vec());
            i += 2;
            start = i;
        } else {
            i += 1;
        }
        if i >= body.len() {
            break;
        }
    }
    if start < body.len() {
        lines.push(body[start..].to_vec());
    }

    if canon == Canonicalization::Relaxed {
        for line in &mut lines {
            let mut out = Vec::with_capacity(line.len());
            let mut in_ws = false;
            for &b in line.iter() {
                if is_wsp(b) {
                    in_ws = true;
                } else {
                    if in_ws {
                        out.push(b' ');
                    }
                    in_ws = false;
                    out.push(b);
                }
            }
            *line = out;
        }
    }

    while lines.last().is_some_and(Vec::is_empty) {
        lines.pop();
    }

    let mut out = Vec::with_capacity(body.len());
    for line in &lines {
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    if out.is_empty() && canon == Canonicalization::Simple {
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Parse a DKIM-style `tag=value; tag=value` list.
///
/// Folding whitespace is removed from base64 tags (`b`, `bh`, `p`).
pub fn parse_tag_list(input: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for seg in input.split(';') {
        let Some((k, v)) = seg.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        let value = if matches!(key.as_str(), "b" | "bh" | "p") {
            v.chars().filter(|c| !c.is_whitespace()).collect()
        } else {
            let unfolded: String = v
                .chars()
                .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
                .collect();
            unfolded.trim().to_string()
        };
        out.push((key, value));
    }
    out
}

fn tag<'a>(tags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// Remove the value of the `b=` tag from a raw signature header value.
pub fn strip_b_value(raw_value: &str) -> String {
    raw_value
        .split(';')
        .map(|seg| {
            let trimmed = seg.trim_start();
            if let Some(rest) = trimmed.strip_prefix('b') {
                if rest.trim_start().starts_with('=') {
                    let eq = seg.find('=').unwrap_or(seg.len());
                    return seg[..=eq.min(seg.len() - 1)].to_string();
                }
            }
            seg.to_string()
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// Select headers named in `h=` from the bottom up (RFC 6376 §5.4.2).
pub fn select_headers<'a>(
    headers: &'a [RawHeader],
    names: &[String],
    exclude: Option<&RawHeader>,
) -> Vec<&'a RawHeader> {
    let mut used = vec![false; headers.len()];
    let mut out = Vec::new();
    for name in names {
        let name = name.trim();
        for idx in (0..headers.len()).rev() {
            if used[idx] {
                continue;
            }
            let h = &headers[idx];
            if exclude.is_some_and(|e| std::ptr::eq(e, h)) {
                continue;
            }
            if h.is(name) {
                used[idx] = true;
                out.push(h);
                break;
            }
        }
    }
    out
}

/// Compute the header-hash input: selected headers + signature header without b= and trailing CRLF.
pub fn header_hash_input(
    selected: &[&RawHeader],
    sig_header: &RawHeader,
    canon: Canonicalization,
) -> Vec<u8> {
    let mut data = String::new();
    for h in selected {
        data.push_str(&canonicalize_header(h, canon));
    }
    let stripped = RawHeader {
        name: sig_header.name.clone(),
        value: strip_b_value(&sig_header.value),
    };
    let canon_sig = canonicalize_header(&stripped, canon);
    data.push_str(canon_sig.trim_end_matches("\r\n"));
    data.into_bytes()
}

/// Compute the base64 body hash for the given canonicalization and optional length limit.
pub fn body_hash(
    body: &[u8],
    canon: Canonicalization,
    limit: Option<usize>,
) -> Result<String, &'static str> {
    let canonical = canonicalize_body(body, canon);
    let slice = match limit {
        Some(l) if l > canonical.len() => return Err("l= exceeds canonical body length"),
        Some(l) => &canonical[..l],
        None => &canonical[..],
    };
    Ok(B64.encode(Sha256::digest(slice)))
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// Parse a DKIM TXT key record (`v=DKIM1; k=rsa; p=...`).
pub fn parse_key_record(txt: &str) -> Result<DkimKeyRecord, KeyError> {
    let tags = parse_tag_list(txt);
    if let Some(v) = tag(&tags, "v") {
        if v != "DKIM1" {
            return Err(KeyError::Perm(format!(
                "unsupported key record version {v}"
            )));
        }
    }
    let k = tag(&tags, "k").unwrap_or("rsa").to_ascii_lowercase();
    let flags = tag(&tags, "t").unwrap_or("");
    let strict = flags.split(':').any(|f| f.trim() == "s");
    let testing = flags.split(':').any(|f| f.trim() == "y");
    let Some(p) = tag(&tags, "p") else {
        return Err(KeyError::Perm("key record missing p=".into()));
    };
    if p.is_empty() {
        return Ok(DkimKeyRecord {
            key: None,
            strict,
            testing,
        });
    }
    let der = B64
        .decode(p)
        .map_err(|_| KeyError::Perm("invalid base64 in p=".into()))?;
    let key = match k.as_str() {
        "rsa" => {
            let pk = PublicKey::from_public_key_der(&der)
                .or_else(|_| PublicKey::from_pkcs1_der(&der))
                .map_err(|_| KeyError::Perm("invalid RSA public key".into()))?;
            if rsa::traits::PublicKeyParts::size(&pk) * 8 < MIN_RSA_BITS {
                return Err(KeyError::Perm("RSA key shorter than 1024 bits".into()));
            }
            DkimPublicKey::Rsa(pk)
        }
        "ed25519" => {
            let bytes: [u8; 32] = der
                .as_slice()
                .try_into()
                .map_err(|_| KeyError::Perm("Ed25519 key must be 32 bytes".into()))?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
                .map_err(|_| KeyError::Perm("invalid Ed25519 public key".into()))?;
            DkimPublicKey::Ed25519(vk)
        }
        other => return Err(KeyError::Perm(format!("unsupported key type {other}"))),
    };
    Ok(DkimKeyRecord {
        key: Some(key),
        strict,
        testing,
    })
}

/// Fetch and parse the key record at `<selector>._domainkey.<domain>`.
pub async fn fetch_key(
    dns: &dyn DnsResolver,
    selector: &str,
    domain: &str,
) -> Result<DkimKeyRecord, KeyError> {
    let name = format!("{selector}._domainkey.{domain}");
    let records = dns
        .lookup_txt(&name)
        .await
        .map_err(|e| KeyError::Temp(e.to_string()))?;
    let Some(first) = records.iter().find(|r| {
        let t = r.trim_start();
        t.starts_with("v=DKIM1") || t.contains("p=")
    }) else {
        return Err(KeyError::Perm(format!("no DKIM key record at {name}")));
    };
    parse_key_record(first)
}

/// Verify a raw signature over the SHA-256 hash of `data`.
pub fn verify_signature(
    key: &DkimPublicKey,
    alg: SigningAlgorithm,
    data: &[u8],
    signature: &[u8],
) -> bool {
    let hash = Sha256::digest(data);
    match (key, alg) {
        (DkimPublicKey::Rsa(pk), SigningAlgorithm::RsaSha256) => pk
            .verify(Pkcs1v15Sign::new::<rsa::sha2::Sha256>(), &hash, signature)
            .is_ok(),
        (DkimPublicKey::Ed25519(vk), SigningAlgorithm::Ed25519Sha256) => {
            let Ok(sig) = ed25519_dalek::Signature::from_slice(signature) else {
                return false;
            };
            vk.verify_strict(&hash, &sig).is_ok()
        }
        _ => false,
    }
}

/// Current Unix time in seconds.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// Verify all DKIM-Signature headers in a raw message.
pub async fn verify_dkim(dns: &dyn DnsResolver, raw: &[u8]) -> Vec<DkimResult> {
    verify_dkim_at(dns, raw, unix_now()).await
}

/// Verify all DKIM-Signature headers at a fixed point in time (for tests).
pub async fn verify_dkim_at(dns: &dyn DnsResolver, raw: &[u8], now: u64) -> Vec<DkimResult> {
    let (headers, body) = split_message(raw);
    let mut out = Vec::new();
    for sig in headers
        .iter()
        .filter(|h| h.is("DKIM-Signature"))
        .take(MAX_DKIM_SIGNATURES)
    {
        out.push(verify_one(dns, &headers, &body, sig, now).await);
    }
    out
}

async fn verify_one(
    dns: &dyn DnsResolver,
    headers: &[RawHeader],
    body: &[u8],
    sig: &RawHeader,
    now: u64,
) -> DkimResult {
    let tags = parse_tag_list(&sig.value);
    let d = tag(&tags, "d").unwrap_or("").to_string();
    let s = tag(&tags, "s").unwrap_or("").to_string();
    let a = tag(&tags, "a").unwrap_or("").to_string();
    let perm = |reason: &str| DkimResult::new(DkimStatus::PermError, &d, &s, &a, Some(reason));

    if tag(&tags, "v") != Some("1") {
        return perm("missing or invalid v= tag");
    }
    let (Some(bh), Some(b), Some(h)) = (tag(&tags, "bh"), tag(&tags, "b"), tag(&tags, "h")) else {
        return perm("missing required bh=, b= or h= tag");
    };
    if d.is_empty() || s.is_empty() {
        return perm("missing d= or s= tag");
    }
    let Some(alg) = SigningAlgorithm::parse(&a) else {
        return perm("unsupported signing algorithm (rsa-sha1 is not accepted, RFC 8301)");
    };
    let signed_names: Vec<String> = h
        .split(':')
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    if !signed_names.iter().any(|n| n.eq_ignore_ascii_case("from")) {
        return perm("h= does not include From");
    }
    let Some((hc, bc)) = parse_canon(tag(&tags, "c")) else {
        return perm("invalid c= canonicalization");
    };
    if let Some(i) = tag(&tags, "i") {
        let auid_dom = i.rsplit('@').next().unwrap_or("").to_ascii_lowercase();
        let dl = d.to_ascii_lowercase();
        if auid_dom != dl && !auid_dom.ends_with(&format!(".{dl}")) {
            return perm("i= domain is not d= or a subdomain");
        }
    }
    if let Some(t) = tag(&tags, "t").and_then(|v| v.parse::<u64>().ok()) {
        if t > now + CLOCK_SKEW_SECS {
            return DkimResult::new(
                DkimStatus::Fail,
                &d,
                &s,
                &a,
                Some("signature timestamp t= is in the future"),
            );
        }
    }
    if let Some(x) = tag(&tags, "x").and_then(|v| v.parse::<u64>().ok()) {
        if let Some(t) = tag(&tags, "t").and_then(|v| v.parse::<u64>().ok()) {
            if x < t {
                return perm("x= is earlier than t=");
            }
        }
        if now > x {
            return DkimResult::new(DkimStatus::Fail, &d, &s, &a, Some("signature expired (x=)"));
        }
    }
    let limit = match tag(&tags, "l") {
        Some(l) => match l.parse::<usize>() {
            Ok(n) => Some(n),
            Err(_) => return perm("invalid l= tag"),
        },
        None => None,
    };

    match body_hash(body, bc, limit) {
        Ok(computed) if computed == bh => {}
        Ok(_) => return DkimResult::new(DkimStatus::Fail, &d, &s, &a, Some("body hash mismatch")),
        Err(e) => return DkimResult::new(DkimStatus::Fail, &d, &s, &a, Some(e)),
    }

    let Ok(sig_bytes) = B64.decode(b) else {
        return perm("invalid base64 in b=");
    };

    let record = match fetch_key(dns, &s, &d).await {
        Ok(r) => r,
        Err(KeyError::Temp(e)) => {
            return DkimResult::new(DkimStatus::TempError, &d, &s, &a, Some(&e))
        }
        Err(KeyError::Perm(e)) => return perm(&e),
    };
    let Some(key) = record.key else {
        return DkimResult::new(DkimStatus::Fail, &d, &s, &a, Some("key revoked (empty p=)"));
    };
    if record.strict {
        if let Some(i) = tag(&tags, "i") {
            let auid_dom = i.rsplit('@').next().unwrap_or("");
            if !auid_dom.eq_ignore_ascii_case(&d) {
                return DkimResult::new(
                    DkimStatus::Fail,
                    &d,
                    &s,
                    &a,
                    Some("t=s key requires i= domain == d="),
                );
            }
        }
    }

    let selected = select_headers(headers, &signed_names, Some(sig));
    let data = header_hash_input(&selected, sig, hc);
    if verify_signature(&key, alg, &data, &sig_bytes) {
        DkimResult::new(DkimStatus::Pass, &d, &s, &a, None)
    } else {
        DkimResult::new(
            DkimStatus::Fail,
            &d,
            &s,
            &a,
            Some("signature verification failed"),
        )
    }
}

/// Parse a `c=` tag into (header, body) canonicalization.
pub fn parse_canon(c: Option<&str>) -> Option<(Canonicalization, Canonicalization)> {
    let Some(c) = c else {
        return Some((Canonicalization::Simple, Canonicalization::Simple));
    };
    let (h, b) = c.split_once('/').unwrap_or((c, "simple"));
    Some((Canonicalization::parse(h)?, Canonicalization::parse(b)?))
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/// Private key used for DKIM / ARC signing.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum DkimSigningKey {
    Rsa(Box<PrivateKey>),
    Ed25519(ed25519_dalek::SigningKey),
}

impl DkimSigningKey {
    /// Algorithm implied by this key.
    pub fn algorithm(&self) -> SigningAlgorithm {
        match self {
            Self::Rsa(_) => SigningAlgorithm::RsaSha256,
            Self::Ed25519(_) => SigningAlgorithm::Ed25519Sha256,
        }
    }

    /// Sign the SHA-256 hash of `data`.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        let hash = Sha256::digest(data);
        match self {
            Self::Rsa(k) => k
                .sign(Pkcs1v15Sign::new::<rsa::sha2::Sha256>(), &hash)
                .map_err(|e| e.to_string()),
            Self::Ed25519(k) => {
                use ed25519_dalek::Signer as _;
                Ok(k.sign(&hash).to_bytes().to_vec())
            }
        }
    }

    /// DNS TXT record value publishing the matching public key.
    pub fn dns_txt_record(&self) -> Result<String, String> {
        match self {
            Self::Rsa(k) => {
                let der = PublicKey::from(k.as_ref())
                    .to_public_key_der()
                    .map_err(|e| e.to_string())?;
                Ok(format!("v=DKIM1; k=rsa; p={}", B64.encode(der.as_bytes())))
            }
            Self::Ed25519(k) => Ok(format!(
                "v=DKIM1; k=ed25519; p={}",
                B64.encode(k.verifying_key().to_bytes())
            )),
        }
    }
}

/// DKIM signer producing `DKIM-Signature` headers.
#[derive(Debug, Clone)]
pub struct DkimSigner {
    pub domain: String,
    pub selector: String,
    pub key: DkimSigningKey,
    pub signed_headers: Vec<String>,
    pub header_canon: Canonicalization,
    pub body_canon: Canonicalization,
    pub expire_after_secs: Option<u64>,
}

impl DkimSigner {
    /// Create a relaxed/relaxed signer covering the common header set.
    pub fn new(
        domain: impl Into<String>,
        selector: impl Into<String>,
        key: DkimSigningKey,
    ) -> Self {
        Self {
            domain: domain.into(),
            selector: selector.into(),
            key,
            signed_headers: ["from", "to", "subject", "date", "message-id"]
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            header_canon: Canonicalization::Relaxed,
            body_canon: Canonicalization::Relaxed,
            expire_after_secs: None,
        }
    }

    /// Produce the `DKIM-Signature` header value for `raw` at time `now`.
    pub fn sign_header_value(&self, raw: &[u8], now: u64) -> Result<String, String> {
        let (headers, body) = split_message(raw);
        let bh = body_hash(&body, self.body_canon, None).map_err(str::to_string)?;
        let present: Vec<String> = self
            .signed_headers
            .iter()
            .filter(|n| headers.iter().any(|h| h.is(n)))
            .cloned()
            .collect();
        let mut value = format!(
            " v=1; a={}; c={}/{}; d={}; s={}; t={now};",
            self.key.algorithm().as_str(),
            self.header_canon.as_str(),
            self.body_canon.as_str(),
            self.domain,
            self.selector,
        );
        if let Some(exp) = self.expire_after_secs {
            let _ = write!(value, " x={};", now + exp);
        }
        let _ = write!(value, " h={}; bh={bh}; b=", present.join(":"));
        let sig_header = RawHeader {
            name: "DKIM-Signature".into(),
            value: value.clone(),
        };
        let selected = select_headers(&headers, &present, None);
        let data = header_hash_input(&selected, &sig_header, self.header_canon);
        let signature = self.key.sign(&data)?;
        value.push_str(&B64.encode(signature));
        Ok(value)
    }

    /// Return a new message with the `DKIM-Signature` header prepended.
    pub fn sign_message(&self, raw: &[u8], now: u64) -> Result<Vec<u8>, String> {
        let value = self.sign_header_value(raw, now)?;
        let mut out = format!("DKIM-Signature:{value}\r\n").into_bytes();
        out.extend_from_slice(raw);
        Ok(out)
    }
}
