use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;
use std::time::Duration;

use crate::core::MxShieldError;
use async_trait::async_trait;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::RData;
use hickory_resolver::TokioResolver;

/// Default per-query DNS timeout (5 seconds).
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Async DNS lookup abstraction used by SPF, DKIM, DMARC, ARC, and DNSBL/URIBL evaluators.
#[async_trait]
pub trait DnsResolver: Send + Sync {
    /// Resolve all TXT records for a domain.
    async fn lookup_txt(&self, domain: &str) -> Result<Vec<String>, MxShieldError>;

    /// Resolve IPv4 A records for a domain.
    async fn lookup_a(&self, domain: &str) -> Result<Vec<Ipv4Addr>, MxShieldError>;

    /// Resolve IPv6 AAAA records for a domain.
    async fn lookup_aaaa(&self, domain: &str) -> Result<Vec<Ipv6Addr>, MxShieldError> {
        let _ = domain;
        Ok(Vec::new())
    }

    /// Resolve MX exchange hostnames for a domain (ordered by preference).
    async fn lookup_mx(&self, domain: &str) -> Result<Vec<String>, MxShieldError> {
        let _ = domain;
        Ok(Vec::new())
    }

    /// Resolve PTR hostnames for an IP address.
    async fn lookup_ptr(&self, ip: IpAddr) -> Result<Vec<String>, MxShieldError> {
        let _ = ip;
        Ok(Vec::new())
    }
}

/// System-backed async DNS resolver powered by hickory-resolver with per-query timeouts.
#[derive(Debug, Clone)]
pub struct HickoryDnsResolver {
    inner: TokioResolver,
    timeout: Duration,
}

impl HickoryDnsResolver {
    /// Build a resolver from the host system configuration (/etc/resolv.conf).
    pub fn from_system_conf() -> Result<Self, MxShieldError> {
        Self::from_system_conf_with_timeout(DEFAULT_DNS_TIMEOUT)
    }

    /// Build a resolver from system config with a custom per-query timeout.
    pub fn from_system_conf_with_timeout(timeout: Duration) -> Result<Self, MxShieldError> {
        let inner = TokioResolver::builder_tokio()
            .and_then(hickory_resolver::ResolverBuilder::build)
            .map_err(|err| MxShieldError::Dns(err.to_string()))?;
        Ok(Self { inner, timeout })
    }
}

fn map_hickory_err<T>(
    res: Result<Result<T, NetError>, tokio::time::error::Elapsed>,
) -> Result<Option<T>, MxShieldError> {
    match res {
        Err(_) => Err(MxShieldError::Dns("dns lookup timed out".into())),
        Ok(Ok(val)) => Ok(Some(val)),
        Ok(Err(err)) if err.is_no_records_found() => Ok(None),
        Ok(Err(err)) => Err(MxShieldError::Dns(err.to_string())),
    }
}

#[async_trait]
impl DnsResolver for HickoryDnsResolver {
    async fn lookup_txt(&self, domain: &str) -> Result<Vec<String>, MxShieldError> {
        match map_hickory_err(
            tokio::time::timeout(self.timeout, self.inner.txt_lookup(domain)).await,
        )? {
            Some(resp) => Ok(resp
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::TXT(txt) => Some(
                        txt.txt_data
                            .iter()
                            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                            .collect::<String>(),
                    ),
                    _ => None,
                })
                .collect()),
            None => Ok(Vec::new()),
        }
    }

    async fn lookup_a(&self, domain: &str) -> Result<Vec<Ipv4Addr>, MxShieldError> {
        match map_hickory_err(
            tokio::time::timeout(self.timeout, self.inner.ipv4_lookup(domain)).await,
        )? {
            Some(resp) => Ok(resp
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::A(addr) => Some(addr.0),
                    _ => None,
                })
                .collect()),
            None => Ok(Vec::new()),
        }
    }

    async fn lookup_aaaa(&self, domain: &str) -> Result<Vec<Ipv6Addr>, MxShieldError> {
        match map_hickory_err(
            tokio::time::timeout(self.timeout, self.inner.ipv6_lookup(domain)).await,
        )? {
            Some(resp) => Ok(resp
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::AAAA(addr) => Some(addr.0),
                    _ => None,
                })
                .collect()),
            None => Ok(Vec::new()),
        }
    }

    async fn lookup_mx(&self, domain: &str) -> Result<Vec<String>, MxShieldError> {
        match map_hickory_err(
            tokio::time::timeout(self.timeout, self.inner.mx_lookup(domain)).await,
        )? {
            Some(resp) => {
                let mut pairs: Vec<(u16, String)> = resp
                    .answers()
                    .iter()
                    .filter_map(|record| match &record.data {
                        RData::MX(mx) => Some((
                            mx.preference,
                            mx.exchange
                                .to_utf8()
                                .trim_end_matches('.')
                                .to_ascii_lowercase(),
                        )),
                        _ => None,
                    })
                    .collect();
                pairs.sort_by_key(|(pref, _)| *pref);
                Ok(pairs.into_iter().map(|(_, host)| host).collect())
            }
            None => Ok(Vec::new()),
        }
    }

    async fn lookup_ptr(&self, ip: IpAddr) -> Result<Vec<String>, MxShieldError> {
        match map_hickory_err(
            tokio::time::timeout(self.timeout, self.inner.reverse_lookup(ip)).await,
        )? {
            Some(resp) => Ok(resp
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::PTR(ptr) => {
                        Some(ptr.0.to_utf8().trim_end_matches('.').to_ascii_lowercase())
                    }
                    _ => None,
                })
                .collect()),
            None => Ok(Vec::new()),
        }
    }
}

/// Deterministic in-memory DNS resolver for unit and integration tests.
#[derive(Debug, Default)]
pub struct MockDnsResolver {
    txt: RwLock<HashMap<String, Vec<String>>>,
    a: RwLock<HashMap<String, Vec<Ipv4Addr>>>,
    aaaa: RwLock<HashMap<String, Vec<Ipv6Addr>>>,
    mx: RwLock<HashMap<String, Vec<String>>>,
    ptr: RwLock<HashMap<IpAddr, Vec<String>>>,
    temp_errors: RwLock<HashSet<String>>,
}

impl MockDnsResolver {
    fn normalize(domain: &str) -> String {
        domain.trim_end_matches('.').to_ascii_lowercase()
    }

    /// Insert TXT records for a domain name.
    pub fn add_txt(&self, domain: impl Into<String>, records: Vec<String>) {
        if let Ok(mut guard) = self.txt.write() {
            guard.insert(Self::normalize(&domain.into()), records);
        }
    }

    /// Insert IPv4 A records for a domain name.
    pub fn add_a(&self, domain: impl Into<String>, ips: Vec<Ipv4Addr>) {
        if let Ok(mut guard) = self.a.write() {
            guard.insert(Self::normalize(&domain.into()), ips);
        }
    }

    /// Insert IPv6 AAAA records for a domain name.
    pub fn add_aaaa(&self, domain: impl Into<String>, ips: Vec<Ipv6Addr>) {
        if let Ok(mut guard) = self.aaaa.write() {
            guard.insert(Self::normalize(&domain.into()), ips);
        }
    }

    /// Insert MX exchange hostnames for a domain name.
    pub fn add_mx(&self, domain: impl Into<String>, exchanges: Vec<String>) {
        if let Ok(mut guard) = self.mx.write() {
            guard.insert(
                Self::normalize(&domain.into()),
                exchanges.into_iter().map(|e| Self::normalize(&e)).collect(),
            );
        }
    }

    /// Insert PTR hostnames for an IP address.
    pub fn add_ptr(&self, ip: IpAddr, names: Vec<String>) {
        if let Ok(mut guard) = self.ptr.write() {
            guard.insert(ip, names.into_iter().map(|n| Self::normalize(&n)).collect());
        }
    }

    /// Simulate a transient DNS lookup error for a domain.
    pub fn add_temp_error(&self, domain: impl Into<String>) {
        if let Ok(mut guard) = self.temp_errors.write() {
            guard.insert(Self::normalize(&domain.into()));
        }
    }

    fn check_temp_error(&self, key: &str) -> Result<(), MxShieldError> {
        let guard = self
            .temp_errors
            .read()
            .map_err(|_| MxShieldError::Dns("mock dns lock poisoned".into()))?;
        if guard.contains(key) {
            return Err(MxShieldError::Dns(format!("simulated SERVFAIL for {key}")));
        }
        Ok(())
    }
}

#[async_trait]
impl DnsResolver for MockDnsResolver {
    async fn lookup_txt(&self, domain: &str) -> Result<Vec<String>, MxShieldError> {
        let key = Self::normalize(domain);
        self.check_temp_error(&key)?;
        let guard = self
            .txt
            .read()
            .map_err(|_| MxShieldError::Dns("mock dns lock poisoned".into()))?;
        Ok(guard.get(&key).cloned().unwrap_or_default())
    }

    async fn lookup_a(&self, domain: &str) -> Result<Vec<Ipv4Addr>, MxShieldError> {
        let key = Self::normalize(domain);
        self.check_temp_error(&key)?;
        let guard = self
            .a
            .read()
            .map_err(|_| MxShieldError::Dns("mock dns lock poisoned".into()))?;
        Ok(guard.get(&key).cloned().unwrap_or_default())
    }

    async fn lookup_aaaa(&self, domain: &str) -> Result<Vec<Ipv6Addr>, MxShieldError> {
        let key = Self::normalize(domain);
        self.check_temp_error(&key)?;
        let guard = self
            .aaaa
            .read()
            .map_err(|_| MxShieldError::Dns("mock dns lock poisoned".into()))?;
        Ok(guard.get(&key).cloned().unwrap_or_default())
    }

    async fn lookup_mx(&self, domain: &str) -> Result<Vec<String>, MxShieldError> {
        let key = Self::normalize(domain);
        self.check_temp_error(&key)?;
        let guard = self
            .mx
            .read()
            .map_err(|_| MxShieldError::Dns("mock dns lock poisoned".into()))?;
        Ok(guard.get(&key).cloned().unwrap_or_default())
    }

    async fn lookup_ptr(&self, ip: IpAddr) -> Result<Vec<String>, MxShieldError> {
        let guard = self
            .ptr
            .read()
            .map_err(|_| MxShieldError::Dns("mock dns lock poisoned".into()))?;
        Ok(guard.get(&ip).cloned().unwrap_or_default())
    }
}
