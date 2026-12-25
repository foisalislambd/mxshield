//! Header & RFC 5322 / MIME anomaly heuristic rules (23 built-in rules).

use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::mime::extract_email_domain;
use crate::core::scoring::{ScanContext, SymbolHit};

use super::{RuleCategory, RuleDescriptor};

const FREEMAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "yahoo.co.uk",
    "ymail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "aol.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "protonmail.com",
    "proton.me",
    "mail.com",
    "gmx.com",
    "gmx.net",
    "zoho.com",
    "yandex.com",
    "yandex.ru",
    "mail.ru",
    "inbox.ru",
    "bk.ru",
    "list.ru",
    "fastmail.com",
    "tutanota.com",
    "tuta.io",
];

/// GTUBE test string (SpamAssassin/Rspamd pipeline test pattern).
pub const GTUBE_PATTERN: &str =
    "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X";

pub fn descriptors() -> Vec<RuleDescriptor> {
    vec![
        RuleDescriptor::new(
            "GTUBE",
            RuleCategory::HeaderAnomaly,
            100.0,
            "GTUBE anti-spam test pattern present in message",
        ),
        RuleDescriptor::new(
            "MISSING_MID",
            RuleCategory::HeaderAnomaly,
            2.0,
            "Message is missing a Message-ID header",
        ),
        RuleDescriptor::new(
            "INVALID_MSGID",
            RuleCategory::HeaderAnomaly,
            2.5,
            "Message-ID header is malformed",
        ),
        RuleDescriptor::new(
            "MISSING_DATE",
            RuleCategory::HeaderAnomaly,
            1.5,
            "Message is missing a Date header",
        ),
        RuleDescriptor::new(
            "DATE_IN_FUTURE",
            RuleCategory::HeaderAnomaly,
            3.0,
            "Date header is more than 24 hours in the future",
        ),
        RuleDescriptor::new(
            "DATE_IN_PAST",
            RuleCategory::HeaderAnomaly,
            2.0,
            "Date header is more than 180 days in the past",
        ),
        RuleDescriptor::new(
            "MISSING_FROM",
            RuleCategory::HeaderAnomaly,
            3.0,
            "Message is missing a From header",
        ),
        RuleDescriptor::new(
            "MULTIPLE_FROM",
            RuleCategory::HeaderAnomaly,
            4.0,
            "Message contains multiple From headers or sender addresses",
        ),
        RuleDescriptor::new(
            "MISSING_TO",
            RuleCategory::HeaderAnomaly,
            1.0,
            "Message has no To header (undisclosed recipients)",
        ),
        RuleDescriptor::new(
            "MISSING_SUBJECT",
            RuleCategory::HeaderAnomaly,
            1.5,
            "Message is missing a Subject header",
        ),
        RuleDescriptor::new(
            "EMPTY_SUBJECT",
            RuleCategory::HeaderAnomaly,
            1.0,
            "Subject header is empty",
        ),
        RuleDescriptor::new(
            "FROM_ENV_MISMATCH",
            RuleCategory::HeaderAnomaly,
            1.5,
            "Envelope MAIL FROM domain differs from header From domain",
        ),
        RuleDescriptor::new(
            "FORGED_OUTLOOK_HTML",
            RuleCategory::HeaderAnomaly,
            3.5,
            "X-Mailer claims Microsoft Outlook with inconsistent Message-ID or HTML structure",
        ),
        RuleDescriptor::new(
            "FORGED_MUA_MOZILLA",
            RuleCategory::HeaderAnomaly,
            3.5,
            "User-Agent/X-Mailer claims Mozilla/Thunderbird with forged Message-ID",
        ),
        RuleDescriptor::new(
            "FREEMAIL_FROM",
            RuleCategory::HeaderAnomaly,
            0.5,
            "From address uses a public freemail provider",
        ),
        RuleDescriptor::new(
            "FREEMAIL_REPLYTO_NEQ_FROM",
            RuleCategory::HeaderAnomaly,
            3.0,
            "Reply-To is a freemail address different from From",
        ),
        RuleDescriptor::new(
            "REPLYTO_DN_EQ_FROM_DN",
            RuleCategory::HeaderAnomaly,
            2.5,
            "Reply-To display name equals From display name with a different email address",
        ),
        RuleDescriptor::new(
            "SUBJ_ALL_CAPS",
            RuleCategory::HeaderAnomaly,
            2.0,
            "Subject line is written entirely in uppercase",
        ),
        RuleDescriptor::new(
            "SUBJ_EXCESS_QP",
            RuleCategory::HeaderAnomaly,
            2.0,
            "Subject uses unnecessary RFC 2047 encoding for plain ASCII",
        ),
        RuleDescriptor::new(
            "R_MIXED_CHARSET",
            RuleCategory::HeaderAnomaly,
            3.5,
            "Text mixes Latin and Cyrillic/Greek scripts within the same word",
        ),
        RuleDescriptor::new(
            "BROKEN_CONTENT_TYPE",
            RuleCategory::HeaderAnomaly,
            2.5,
            "Content-Type header is syntactically malformed",
        ),
        RuleDescriptor::new(
            "BASE64_HTML_ONLY",
            RuleCategory::HeaderAnomaly,
            2.0,
            "Message is base64-encoded HTML-only with no text/plain part",
        ),
        RuleDescriptor::new(
            "MISSING_MIME_VERSION",
            RuleCategory::HeaderAnomaly,
            1.5,
            "MIME headers present without MIME-Version header",
        ),
        RuleDescriptor::new(
            "RECEIVED_COUNT_EXCESSIVE",
            RuleCategory::HeaderAnomaly,
            2.5,
            "Message traversed an excessive number of Received hops",
        ),
    ]
}

pub fn evaluate(ctx: &ScanContext) -> Vec<SymbolHit> {
    let mut hits = Vec::new();
    let msg = &ctx.message;

    // GTUBE: scan the raw message so the pattern is caught in any part,
    // including base64-decoded bodies re-serialized by senders verbatim.
    if ctx
        .raw_message
        .windows(GTUBE_PATTERN.len())
        .any(|w| w == GTUBE_PATTERN.as_bytes())
        || msg.text_body.contains(GTUBE_PATTERN)
        || msg.html_body.contains(GTUBE_PATTERN)
    {
        hits.push(SymbolHit::new(
            "GTUBE",
            100.0,
            "GTUBE anti-spam test pattern present in message",
        ));
    }

    // 1 & 2. MISSING_MID / INVALID_MSGID
    match msg.message_id.as_deref() {
        None => hits.push(SymbolHit::new(
            "MISSING_MID",
            2.0,
            "Message is missing a Message-ID header",
        )),
        Some(mid) => {
            if !is_valid_message_id(mid) {
                hits.push(
                    SymbolHit::new("INVALID_MSGID", 2.5, "Message-ID header is malformed")
                        .with_option(mid.trim()),
                );
            }
        }
    }

    // 3, 4 & 5. MISSING_DATE / DATE_IN_FUTURE / DATE_IN_PAST
    match msg.date.as_deref() {
        None => hits.push(SymbolHit::new(
            "MISSING_DATE",
            1.5,
            "Message is missing a Date header",
        )),
        Some(date_str) => {
            if let Some(msg_ts) = parse_rfc5322_date_unix(date_str) {
                let now_ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(0));
                if now_ts > 0 {
                    if msg_ts > now_ts + 86_400 {
                        hits.push(
                            SymbolHit::new(
                                "DATE_IN_FUTURE",
                                3.0,
                                "Date header is more than 24 hours in the future",
                            )
                            .with_option(date_str.trim()),
                        );
                    } else if msg_ts < now_ts - 180 * 86_400 {
                        hits.push(
                            SymbolHit::new(
                                "DATE_IN_PAST",
                                2.0,
                                "Date header is more than 180 days in the past",
                            )
                            .with_option(date_str.trim()),
                        );
                    }
                }
            }
        }
    }

    // 6 & 7. MISSING_FROM / MULTIPLE_FROM
    let from_headers = msg.headers_named("from");
    if from_headers.is_empty() {
        hits.push(SymbolHit::new(
            "MISSING_FROM",
            3.0,
            "Message is missing a From header",
        ));
    } else if from_headers.len() > 1
        || from_headers
            .first()
            .is_some_and(|f| count_email_addresses(f) > 1)
    {
        hits.push(SymbolHit::new(
            "MULTIPLE_FROM",
            4.0,
            "Message contains multiple From headers or sender addresses",
        ));
    }

    // 8. MISSING_TO
    if msg.to.is_empty() {
        hits.push(SymbolHit::new(
            "MISSING_TO",
            1.0,
            "Message has no To header (undisclosed recipients)",
        ));
    }

    // 9, 10, 17, 18. Subject checks
    match msg.subject.as_deref() {
        None => hits.push(SymbolHit::new(
            "MISSING_SUBJECT",
            1.5,
            "Message is missing a Subject header",
        )),
        Some(subj) => {
            let trimmed = subj.trim();
            if trimmed.is_empty() {
                hits.push(SymbolHit::new(
                    "EMPTY_SUBJECT",
                    1.0,
                    "Subject header is empty",
                ));
            } else {
                let letters: Vec<char> = trimmed.chars().filter(|c| c.is_alphabetic()).collect();
                if letters.len() >= 10 && letters.iter().all(|c| c.is_uppercase()) {
                    hits.push(SymbolHit::new(
                        "SUBJ_ALL_CAPS",
                        2.0,
                        "Subject line is written entirely in uppercase",
                    ));
                }
                if has_excessive_encoded_subject(trimmed) {
                    hits.push(SymbolHit::new(
                        "SUBJ_EXCESS_QP",
                        2.0,
                        "Subject uses unnecessary RFC 2047 encoding for plain ASCII",
                    ));
                }
            }
        }
    }

    // 11. FROM_ENV_MISMATCH (ignoring same organizational domain / subdomain)
    if let (Some(env_dom), Some(hdr_dom)) = (
        ctx.envelope_from.as_deref().and_then(extract_email_domain),
        msg.from_domain(),
    ) {
        if !domains_related(&env_dom, &hdr_dom) {
            hits.push(
                SymbolHit::new(
                    "FROM_ENV_MISMATCH",
                    1.5,
                    "Envelope MAIL FROM domain differs from header From domain",
                )
                .with_option(format!("{env_dom} != {hdr_dom}")),
            );
        }
    }

    // 12. FORGED_OUTLOOK_HTML
    if let Some(mailer) = msg.header("x-mailer") {
        let m_lower = mailer.to_ascii_lowercase();
        if m_lower.contains("microsoft outlook") || m_lower.contains("outlook express") {
            let mid_lower = msg.message_id.as_deref().unwrap_or("").to_ascii_lowercase();
            let has_outlook_mid = mid_lower.contains("outlook")
                || mid_lower.contains("prod.outlook.com")
                || mid_lower.contains("microsoft")
                || mid_lower.contains('$');
            let has_html_without_mso = !msg.html_body.is_empty()
                && !msg.html_body.to_ascii_lowercase().contains("microsoft")
                && !msg.html_body.to_ascii_lowercase().contains("mso-")
                && !has_outlook_mid;
            if has_html_without_mso {
                hits.push(
                    SymbolHit::new(
                        "FORGED_OUTLOOK_HTML",
                        3.5,
                        "X-Mailer claims Microsoft Outlook with inconsistent Message-ID or HTML structure",
                    )
                    .with_option(mailer.trim()),
                );
            }
        }
    }

    // 13. FORGED_MUA_MOZILLA
    let ua = msg
        .header("user-agent")
        .or_else(|| msg.header("x-mailer"))
        .unwrap_or("");
    let ua_lower = ua.to_ascii_lowercase();
    if ua_lower.contains("thunderbird") || ua_lower.contains("mozilla/") {
        if let Some(mid) = msg.message_id.as_deref() {
            let inner = mid.trim().trim_start_matches('<').trim_end_matches('>');
            let local = inner.split('@').next().unwrap_or("");
            // Legitimate Thunderbird Message-IDs are UUIDs or hex.hex timestamps (>= 16 chars)
            let looks_like_mozilla_mid = local.len() >= 16
                && local
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || c == '-' || c == '.');
            if !looks_like_mozilla_mid {
                hits.push(
                    SymbolHit::new(
                        "FORGED_MUA_MOZILLA",
                        3.5,
                        "User-Agent/X-Mailer claims Mozilla/Thunderbird with forged Message-ID",
                    )
                    .with_option(ua.trim()),
                );
            }
        }
    }

    // 14, 15, 16. Freemail & Reply-To anomalies
    let from_addr = msg.from.as_deref().and_then(extract_email_address);
    let from_dom = msg.from_domain();
    let from_dn = msg.from.as_deref().and_then(extract_display_name);

    if let Some(ref fd) = from_dom {
        if is_freemail_domain(fd) {
            hits.push(
                SymbolHit::new(
                    "FREEMAIL_FROM",
                    0.5,
                    "From address uses a public freemail provider",
                )
                .with_option(fd.clone()),
            );
        }
    }

    if let Some(reply_to) = msg.header("reply-to") {
        let rt_addr = extract_email_address(reply_to);
        let rt_dom = extract_email_domain(reply_to);
        let rt_dn = extract_display_name(reply_to);

        if let (Some(ref rd), Some(ref ra), Some(ref fa)) = (&rt_dom, &rt_addr, &from_addr) {
            if is_freemail_domain(rd) && ra != fa {
                hits.push(
                    SymbolHit::new(
                        "FREEMAIL_REPLYTO_NEQ_FROM",
                        3.0,
                        "Reply-To is a freemail address different from From",
                    )
                    .with_option(format!("{ra} != {fa}")),
                );
            }
        }

        if let (Some(ref rdn), Some(ref fdn), Some(ref ra), Some(ref fa)) =
            (&rt_dn, &from_dn, &rt_addr, &from_addr)
        {
            if !rdn.is_empty() && rdn.eq_ignore_ascii_case(fdn) && ra != fa {
                hits.push(
                    SymbolHit::new(
                        "REPLYTO_DN_EQ_FROM_DN",
                        2.5,
                        "Reply-To display name equals From display name with a different email address",
                    )
                    .with_option(rdn.clone()),
                );
            }
        }
    }

    // 19. R_MIXED_CHARSET (mixed Latin + Cyrillic/Greek within same token)
    let subject_and_body = format!(
        "{} {}",
        msg.subject.as_deref().unwrap_or(""),
        msg.combined_text()
    );
    if let Some(mixed_token) = find_mixed_script_token(&subject_and_body) {
        hits.push(
            SymbolHit::new(
                "R_MIXED_CHARSET",
                3.5,
                "Text mixes Latin and Cyrillic/Greek scripts within the same word",
            )
            .with_option(mixed_token),
        );
    }

    // 20. BROKEN_CONTENT_TYPE
    if let Some(ct) = msg.header("content-type") {
        if is_broken_content_type(ct) {
            hits.push(
                SymbolHit::new(
                    "BROKEN_CONTENT_TYPE",
                    2.5,
                    "Content-Type header is syntactically malformed",
                )
                .with_option(ct.trim()),
            );
        }
    }

    // 21. BASE64_HTML_ONLY
    let ct_lower = msg.content_type.to_ascii_lowercase();
    let cte_lower = msg
        .header("content-transfer-encoding")
        .unwrap_or("")
        .to_ascii_lowercase();
    if ct_lower.starts_with("text/html")
        && cte_lower.contains("base64")
        && msg.text_body.trim().is_empty()
    {
        hits.push(SymbolHit::new(
            "BASE64_HTML_ONLY",
            2.0,
            "Message is base64-encoded HTML-only with no text/plain part",
        ));
    }

    // 22. MISSING_MIME_VERSION
    let uses_mime_features =
        ct_lower.starts_with("multipart/") || msg.header("content-transfer-encoding").is_some();
    if uses_mime_features && msg.header("mime-version").is_none() {
        hits.push(SymbolHit::new(
            "MISSING_MIME_VERSION",
            1.5,
            "MIME headers present without MIME-Version header",
        ));
    }

    // 23. RECEIVED_COUNT_EXCESSIVE
    let received_count = msg.headers_named("received").len();
    if received_count > 12 {
        hits.push(
            SymbolHit::new(
                "RECEIVED_COUNT_EXCESSIVE",
                2.5,
                "Message traversed an excessive number of Received hops",
            )
            .with_option(received_count.to_string()),
        );
    }

    hits
}

pub(crate) fn is_freemail_domain(domain: &str) -> bool {
    let lower = domain.to_ascii_lowercase();
    FREEMAIL_DOMAINS.iter().any(|&d| lower == d)
}

pub(crate) fn domains_related(a: &str, b: &str) -> bool {
    let a = a.to_ascii_lowercase();
    let b = b.to_ascii_lowercase();
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

pub(crate) fn extract_email_address(header_val: &str) -> Option<String> {
    let trimmed = header_val.trim();
    let candidate = if let (Some(start), Some(end)) = (trimmed.find('<'), trimmed.rfind('>')) {
        if start < end {
            &trimmed[start + 1..end]
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let clean = candidate.trim().to_ascii_lowercase();
    if clean.contains('@') && !clean.contains(char::is_whitespace) {
        Some(clean)
    } else {
        None
    }
}

pub(crate) fn extract_display_name(header_val: &str) -> Option<String> {
    let trimmed = header_val.trim();
    let start = trimmed.find('<')?;
    let raw_name = trimmed[..start].trim().trim_matches('"').trim();
    if raw_name.is_empty() {
        None
    } else {
        Some(raw_name.to_string())
    }
}

fn is_valid_message_id(mid: &str) -> bool {
    let trimmed = mid.trim();
    if !trimmed.starts_with('<') || !trimmed.ends_with('>') || trimmed.len() < 5 {
        return false;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    if inner.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = inner.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && domain.contains('.') && !domain.contains('@')
}

fn count_email_addresses(header_val: &str) -> usize {
    // Count '@' signs outside quoted strings
    let mut in_quotes = false;
    let mut count = 0usize;
    for ch in header_val.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '@' if !in_quotes => count += 1,
            _ => {}
        }
    }
    count
}

fn has_excessive_encoded_subject(subj: &str) -> bool {
    let lower = subj.to_ascii_lowercase();
    // Flag RFC 2047 encoded words that only encode plain ASCII (e.g. =?utf-8?Q?...?= or =?us-ascii?B?...?=)
    let mut count = 0usize;
    let mut rest = lower.as_str();
    while let Some(pos) = rest.find("=?") {
        let after = &rest[pos + 2..];
        if let Some(end) = after.find("?=") {
            let token = &after[..end];
            if token.starts_with("us-ascii?")
                || token.starts_with("iso-8859-1?q?")
                || token.starts_with("utf-8?q?")
            {
                // Count encoded hex escapes like =41
                let hex_escapes = token.matches('=').count();
                if hex_escapes >= 4 {
                    return true;
                }
            }
            count += 1;
            rest = &after[end + 2..];
        } else {
            break;
        }
    }
    count >= 4
}

pub(crate) fn find_mixed_script_token(text: &str) -> Option<String> {
    for word in text.split_whitespace() {
        let mut has_latin = false;
        let mut has_cyrillic_or_greek = false;
        for ch in word.chars() {
            if ch.is_ascii_alphabetic() {
                has_latin = true;
            } else if ('Ѐ'..='ӿ').contains(&ch) || ('Ͱ'..='Ͽ').contains(&ch) {
                has_cyrillic_or_greek = true;
            }
            if has_latin && has_cyrillic_or_greek {
                return Some(word.chars().take(48).collect());
            }
        }
    }
    None
}

fn is_broken_content_type(ct: &str) -> bool {
    let trimmed = ct.trim();
    if trimmed.is_empty() {
        return true;
    }
    let media = trimmed.split(';').next().unwrap_or("").trim();
    let Some((top, sub)) = media.split_once('/') else {
        return true;
    };
    if top.is_empty() || sub.is_empty() || sub.contains('/') {
        return true;
    }
    // Unbalanced double quotes in Content-Type parameters
    if trimmed.chars().filter(|&c| c == '"').count() % 2 != 0 {
        return true;
    }
    // Multipart without boundary parameter
    if top.eq_ignore_ascii_case("multipart") && !trimmed.to_ascii_lowercase().contains("boundary=")
    {
        return true;
    }
    false
}

/// Pure-Rust RFC 5322 Date parser returning Unix timestamp in seconds.
pub(crate) fn parse_rfc5322_date_unix(date: &str) -> Option<i64> {
    // Strip optional day-of-week prefix like "Fri, "
    let s = date.trim();
    let s = if let Some((_, after)) = s.split_once(',') {
        after.trim()
    } else {
        s
    };
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let day: i64 = parts[0].parse().ok()?;
    let month: i64 = match parts[1].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[2].parse().ok()?;
    let time_parts: Vec<&str> = parts[3].split(':').collect();
    if time_parts.len() < 2 {
        return None;
    }
    let hour: i64 = time_parts[0].parse().ok()?;
    let minute: i64 = time_parts[1].parse().ok()?;
    let second: i64 = time_parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);

    if !(1..=31).contains(&day)
        || !(1970..=2100).contains(&year)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let mut ts = days * 86_400 + hour * 3600 + minute * 60 + second;

    if let Some(tz) = parts.get(4) {
        if let Some(offset_secs) = parse_tz_offset(tz) {
            ts -= offset_secs;
        }
    }
    Some(ts)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    // Howard Hinnant's civil-from-days inverse algorithm (proleptic Gregorian)
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_tz_offset(tz: &str) -> Option<i64> {
    if tz.len() == 5 && (tz.starts_with('+') || tz.starts_with('-')) {
        let sign: i64 = if tz.starts_with('-') { -1 } else { 1 };
        let hh: i64 = tz[1..3].parse().ok()?;
        let mm: i64 = tz[3..5].parse().ok()?;
        return Some(sign * (hh * 3600 + mm * 60));
    }
    match tz.to_ascii_uppercase().as_str() {
        "UTC" | "GMT" | "Z" => Some(0),
        "EDT" => Some(-4 * 3600),
        "EST" | "CDT" => Some(-5 * 3600),
        "CST" | "MDT" => Some(-6 * 3600),
        "MST" | "PDT" => Some(-7 * 3600),
        "PST" => Some(-8 * 3600),
        _ => None,
    }
}
