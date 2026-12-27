use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use crate::core::SymbolHit;
use tokio::task::JoinSet;

use crate::auth::dmarc::organizational_domain;
use crate::auth::dns::DnsResolver;

/// DNSBL return codes live in 127.0.0.0/8; 127.255.255.0/24 is the
/// Spamhaus-style "query error / blocked resolver" range and must never
/// score as a listing.
fn is_listing_code(addr: Ipv4Addr) -> bool {
    let o = addr.octets();
    o[0] == 127 && !(o[1] == 255 && o[2] == 255)
}

fn is_query_error_code(addr: Ipv4Addr) -> bool {
    let o = addr.octets();
    o[0] == 127 && o[1] == 255 && o[2] == 255
}

/// Private/loopback/link-local clients are never DNSBL-queried: internal
/// senders would only produce noise (and leak internal addresses).
fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // unique-local fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

/// Format an IPv4 address in reverse-octet notation for DNSBL queries.
pub fn reverse_ipv4(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.{}", o[3], o[2], o[1], o[0])
}

/// Format an IPv6 address in 32-nibble reversed notation for DNSBL queries (RFC 5782 §2.4).
pub fn reverse_ipv6(ip: Ipv6Addr) -> String {
    let mut nibbles = Vec::with_capacity(32);
    for &byte in ip.octets().iter().rev() {
        nibbles.push(format!("{:x}", byte & 0x0f));
        nibbles.push(format!("{:x}", byte >> 4));
    }
    nibbles.join(".")
}

/// Check an IPv4 or IPv6 address against all configured DNSBL zones in parallel.
pub async fn check_dnsbl_parallel<S: std::hash::BuildHasher>(
    dns: Arc<dyn DnsResolver>,
    ip: IpAddr,
    zones: &[String],
    weights: &HashMap<String, f64, S>,
) -> Vec<SymbolHit> {
    if zones.is_empty() || is_internal_ip(ip) {
        return Vec::new();
    }
    let reversed = match ip {
        IpAddr::V4(v4) => reverse_ipv4(v4),
        IpAddr::V6(v6) => reverse_ipv6(v6),
    };

    let mut set = JoinSet::new();
    for zone in zones {
        let dns = Arc::clone(&dns);
        let zone = zone.clone();
        let query = format!("{reversed}.{zone}");
        let weight = weights.get(&zone).copied().unwrap_or(5.0);
        set.spawn(async move {
            match dns.lookup_a(&query).await {
                Ok(addrs) => {
                    if let Some(code) = addrs.iter().copied().find(|a| is_listing_code(*a)) {
                        Some(
                            SymbolHit::new(
                                "DNSBL_LISTED",
                                weight,
                                format!("Client IP listed on DNSBL {zone} ({code})"),
                            )
                            .with_option(format!("{zone}={code}")),
                        )
                    } else if addrs.iter().copied().any(is_query_error_code) {
                        // Resolver blocked / query error: visible, never scored.
                        Some(
                            SymbolHit::new(
                                "DNSBL_QUERY_ERROR",
                                0.0,
                                format!(
                                    "DNSBL {zone} returned a query-error code; check resolver policy"
                                ),
                            )
                            .with_option(zone),
                        )
                    } else {
                        None
                    }
                }
                _ => None,
            }
        });
    }

    let mut hits = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(hit)) = res {
            hits.push(hit);
        }
    }
    hits
}

/// Check extracted URL domains against all configured URIBL/SURBL zones in parallel.
pub async fn check_uribl_parallel<S: std::hash::BuildHasher>(
    dns: Arc<dyn DnsResolver>,
    urls: &[String],
    zones: &[String],
    weights: &HashMap<String, f64, S>,
) -> Vec<SymbolHit> {
    if zones.is_empty() || urls.is_empty() {
        return Vec::new();
    }

    let mut seen_domains = HashSet::new();
    for url in urls {
        if let Some(host) = extract_url_host(url) {
            // URIBL zones list registrable domains, not subdomains, and
            // IP-literal hosts are not listable.
            if host.parse::<IpAddr>().is_err() {
                seen_domains.insert(organizational_domain(&host));
            }
        }
    }

    let mut set = JoinSet::new();
    for host in seen_domains {
        for zone in zones {
            let dns = Arc::clone(&dns);
            let host = host.clone();
            let zone = zone.clone();
            let query = format!("{host}.{zone}");
            let weight = weights.get(&zone).copied().unwrap_or(4.5);
            set.spawn(async move {
                match dns.lookup_a(&query).await {
                    Ok(addrs) => addrs
                        .iter()
                        .copied()
                        .find(|a| is_listing_code(*a))
                        .map(|code| {
                            SymbolHit::new(
                                "URIBL_LISTED",
                                weight,
                                format!("URL domain {host} listed on URIBL {zone} ({code})"),
                            )
                            .with_option(format!("{host}@{zone}={code}"))
                        }),
                    _ => None,
                }
            });
        }
    }

    let mut hits = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(hit)) = res {
            hits.push(hit);
        }
    }
    hits
}

/// Extract normalized lowercase hostname from a URL string.
pub fn extract_url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host_port = rest.split(['/', '?', '#']).next()?;
    let host = host_port.split('@').next_back()?;
    let host = host.split(':').next()?;
    let clean = host.trim_matches('.').to_ascii_lowercase();
    if clean.contains('.') && !clean.is_empty() {
        Some(clean)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::MockDnsResolver;

    #[tokio::test]
    async fn dnsbl_query_error_codes_never_score_and_internal_ips_skipped() {
        let dns = Arc::new(MockDnsResolver::default());
        // Spamhaus-style blocked-resolver error for 203.0.113.42.
        dns.add_a(
            "42.113.0.203.zen.spamhaus.org",
            vec![Ipv4Addr::new(127, 255, 255, 254)],
        );
        // A real listing for 203.0.113.43.
        dns.add_a(
            "43.113.0.203.zen.spamhaus.org",
            vec![Ipv4Addr::new(127, 0, 0, 2)],
        );
        let zones = vec!["zen.spamhaus.org".to_string()];

        let hits = check_dnsbl_parallel(
            Arc::clone(&dns) as Arc<dyn DnsResolver>,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
            &zones,
            &HashMap::new(),
        )
        .await;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "DNSBL_QUERY_ERROR");
        assert_eq!(hits[0].score, 0.0);

        let hits = check_dnsbl_parallel(
            Arc::clone(&dns) as Arc<dyn DnsResolver>,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 43)),
            &zones,
            &HashMap::new(),
        )
        .await;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "DNSBL_LISTED");
        assert!(hits[0].options[0].contains("127.0.0.2"));

        // Internal clients are not queried at all.
        dns.add_a(
            "5.1.168.192.zen.spamhaus.org",
            vec![Ipv4Addr::new(127, 0, 0, 2)],
        );
        let hits = check_dnsbl_parallel(
            dns as Arc<dyn DnsResolver>,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
            &zones,
            &HashMap::new(),
        )
        .await;
        assert_eq!(hits.len(), 0);
    }

    #[tokio::test]
    async fn uribl_queries_registrable_domain_and_skips_ip_hosts() {
        let dns = Arc::new(MockDnsResolver::default());
        dns.add_a(
            "evil-phish.example.multi.surbl.org",
            vec![Ipv4Addr::new(127, 0, 0, 64)],
        );
        let hits = check_uribl_parallel(
            dns as Arc<dyn DnsResolver>,
            &[
                "https://login.secure.evil-phish.example/verify".into(),
                "http://203.0.113.9/login".into(),
            ],
            &["multi.surbl.org".into()],
            &HashMap::new(),
        )
        .await;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "URIBL_LISTED");
        assert!(hits[0].options[0].starts_with("evil-phish.example@"));
    }
}
