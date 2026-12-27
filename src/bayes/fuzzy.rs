//! 64-bit SimHash / shingling fuzzy body hashing for near-duplicate spam detection.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::core::config::BayesConfig;
use crate::core::{MxShieldError, Rule, ScanContext, SymbolHit};
use async_trait::async_trait;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};

const REDIS_TIMEOUT: Duration = Duration::from_secs(3);

/// Compute a 64-bit SimHash fingerprint using 3-word shingles (or 4-char shingles for short text).
pub fn simhash_text(text: &str) -> u64 {
    let words: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() >= 2)
        .map(str::to_ascii_lowercase)
        .collect();

    let mut features: Vec<String> = Vec::new();
    if words.len() >= 3 {
        for win in words.windows(3) {
            features.push(format!("{} {} {}", win[0], win[1], win[2]));
        }
    } else {
        let compact: String = text
            .chars()
            .filter(|c| c.is_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let bytes = compact.as_bytes();
        if bytes.len() >= 4 {
            for win in bytes.windows(4) {
                features.push(String::from_utf8_lossy(win).into_owned());
            }
        } else if !compact.is_empty() {
            features.push(compact);
        }
    }

    if features.is_empty() {
        return 0;
    }

    let mut bit_weights = [0_i64; 64];
    for feat in &features {
        let h = fnv1a_64(feat.as_bytes());
        for (bit, slot) in bit_weights.iter_mut().enumerate() {
            if (h >> bit) & 1 == 1 {
                *slot += 1;
            } else {
                *slot -= 1;
            }
        }
    }

    let mut fingerprint = 0_u64;
    for (bit, &w) in bit_weights.iter().enumerate() {
        if w > 0 {
            fingerprint |= 1_u64 << bit;
        }
    }
    fingerprint
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Hamming distance between two 64-bit SimHash fingerprints.
pub fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// A matched entry from a fuzzy hash store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzyHit {
    pub matched_hash: u64,
    pub distance: u32,
    pub label: String,
    pub weight: f64,
}

/// Pluggable storage backend for SimHash fuzzy fingerprints.
#[async_trait]
pub trait FuzzyStore: Send + Sync {
    /// Store a known spam fingerprint with an associated label and weight.
    async fn record(&self, hash: u64, label: &str, weight: f64) -> Result<(), MxShieldError>;

    /// Find the closest stored fingerprint within max_distance Hamming bits.
    async fn find_nearest(
        &self,
        hash: u64,
        max_distance: u32,
    ) -> Result<Option<FuzzyHit>, MxShieldError>;

    /// Number of stored fuzzy fingerprints.
    async fn count(&self) -> Result<usize, MxShieldError>;
}

/// In-memory FuzzyStore for standalone deployments and testing.
#[derive(Debug, Default)]
pub struct InMemoryFuzzyStore {
    entries: RwLock<HashMap<u64, (String, f64)>>,
}

#[async_trait]
impl FuzzyStore for InMemoryFuzzyStore {
    async fn record(&self, hash: u64, label: &str, weight: f64) -> Result<(), MxShieldError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| MxShieldError::Store("in-memory fuzzy lock poisoned".into()))?;
        guard.insert(hash, (label.to_string(), weight));
        Ok(())
    }

    async fn find_nearest(
        &self,
        hash: u64,
        max_distance: u32,
    ) -> Result<Option<FuzzyHit>, MxShieldError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| MxShieldError::Store("in-memory fuzzy lock poisoned".into()))?;
        let mut best: Option<FuzzyHit> = None;
        for (&stored, (label, weight)) in guard.iter() {
            let dist = hamming_distance(hash, stored);
            if dist <= max_distance && best.as_ref().is_none_or(|b| dist < b.distance) {
                best = Some(FuzzyHit {
                    matched_hash: stored,
                    distance: dist,
                    label: label.clone(),
                    weight: *weight,
                });
            }
        }
        Ok(best)
    }

    async fn count(&self) -> Result<usize, MxShieldError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| MxShieldError::Store("in-memory fuzzy lock poisoned".into()))?;
        Ok(guard.len())
    }
}

/// On-disk FuzzyStore (JSON, atomic rewrite on record) so fuzzy training
/// survives restarts on single-node deployments without Redis.
#[derive(Debug)]
pub struct FileFuzzyStore {
    path: std::path::PathBuf,
    entries: RwLock<HashMap<u64, (String, f64)>>,
}

impl FileFuzzyStore {
    /// Open (or create) the fuzzy store file at `path`.
    pub fn new(path: impl Into<std::path::PathBuf>) -> Result<Self, MxShieldError> {
        let path = path.into();
        let mut entries = HashMap::new();
        if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            let loaded: HashMap<String, (String, f64)> =
                serde_json::from_str(&raw).map_err(|err| {
                    MxShieldError::Store(format!("corrupt fuzzy store {}: {err}", path.display()))
                })?;
            for (hex, value) in loaded {
                if let Ok(hash) = u64::from_str_radix(&hex, 16) {
                    entries.insert(hash, value);
                }
            }
        } else if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        Ok(Self {
            path,
            entries: RwLock::new(entries),
        })
    }

    fn persist(&self, entries: &HashMap<u64, (String, f64)>) -> Result<(), MxShieldError> {
        let serializable: HashMap<String, (String, f64)> = entries
            .iter()
            .map(|(hash, value)| (format!("{hash:016x}"), value.clone()))
            .collect();
        let raw = serde_json::to_string(&serializable)
            .map_err(|err| MxShieldError::Store(err.to_string()))?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, raw)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[async_trait]
impl FuzzyStore for FileFuzzyStore {
    async fn record(&self, hash: u64, label: &str, weight: f64) -> Result<(), MxShieldError> {
        let snapshot = {
            let mut guard = self
                .entries
                .write()
                .map_err(|_| MxShieldError::Store("file fuzzy lock poisoned".into()))?;
            guard.insert(hash, (label.to_string(), weight));
            guard.clone()
        };
        self.persist(&snapshot)
    }

    async fn find_nearest(
        &self,
        hash: u64,
        max_distance: u32,
    ) -> Result<Option<FuzzyHit>, MxShieldError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| MxShieldError::Store("file fuzzy lock poisoned".into()))?;
        let mut best: Option<FuzzyHit> = None;
        for (&stored, (label, weight)) in guard.iter() {
            let dist = hamming_distance(hash, stored);
            if dist <= max_distance && best.as_ref().is_none_or(|b| dist < b.distance) {
                best = Some(FuzzyHit {
                    matched_hash: stored,
                    distance: dist,
                    label: label.clone(),
                    weight: *weight,
                });
            }
        }
        Ok(best)
    }

    async fn count(&self) -> Result<usize, MxShieldError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| MxShieldError::Store("file fuzzy lock poisoned".into()))?;
        Ok(guard.len())
    }
}

/// Valkey / Redis backed FuzzyStore.
#[derive(Debug, Clone)]
pub struct RedisFuzzyStore {
    client: redis::Client,
    key_prefix: String,
}

impl RedisFuzzyStore {
    /// Connect to a Valkey or Redis URL for fuzzy hash storage.
    pub fn new(redis_url: &str, key_prefix: impl Into<String>) -> Result<Self, MxShieldError> {
        let client = redis::Client::open(redis_url).map_err(|err| {
            MxShieldError::Store(format!("redis fuzzy client init failed: {err}"))
        })?;
        Ok(Self {
            client,
            key_prefix: key_prefix.into(),
        })
    }

    fn hashes_key(&self) -> String {
        format!("{}:hashes", self.key_prefix)
    }

    async fn conn(&self) -> Result<redis::aio::MultiplexedConnection, MxShieldError> {
        tokio::time::timeout(
            REDIS_TIMEOUT,
            self.client.get_multiplexed_async_connection(),
        )
        .await
        .map_err(|_| MxShieldError::Store("redis fuzzy connect timed out".into()))?
        .map_err(|err| MxShieldError::Store(format!("redis fuzzy connect failed: {err}")))
    }
}

#[async_trait]
impl FuzzyStore for RedisFuzzyStore {
    async fn record(&self, hash: u64, label: &str, weight: f64) -> Result<(), MxShieldError> {
        let mut conn = self.conn().await?;
        let field = format!("{hash:016x}");
        let value = format!("{weight}|{label}");
        tokio::time::timeout(
            REDIS_TIMEOUT,
            conn.hset::<_, _, _, ()>(self.hashes_key(), field, value),
        )
        .await
        .map_err(|_| MxShieldError::Store("redis fuzzy hset timed out".into()))?
        .map_err(|err| MxShieldError::Store(format!("redis fuzzy hset failed: {err}")))?;
        Ok(())
    }

    async fn find_nearest(
        &self,
        hash: u64,
        max_distance: u32,
    ) -> Result<Option<FuzzyHit>, MxShieldError> {
        let mut conn = self.conn().await?;
        let all: HashMap<String, String> =
            tokio::time::timeout(REDIS_TIMEOUT, conn.hgetall(self.hashes_key()))
                .await
                .map_err(|_| MxShieldError::Store("redis fuzzy hgetall timed out".into()))?
                .map_err(|err| {
                    MxShieldError::Store(format!("redis fuzzy hgetall failed: {err}"))
                })?;

        let mut best: Option<FuzzyHit> = None;
        for (hex_hash, meta) in all {
            let Ok(stored) = u64::from_str_radix(&hex_hash, 16) else {
                continue;
            };
            let dist = hamming_distance(hash, stored);
            if dist <= max_distance && best.as_ref().is_none_or(|b| dist < b.distance) {
                let (w_str, label) = meta.split_once('|').unwrap_or(("6.0", "fuzzy"));
                let weight = w_str.parse::<f64>().unwrap_or(6.0);
                best = Some(FuzzyHit {
                    matched_hash: stored,
                    distance: dist,
                    label: label.to_string(),
                    weight,
                });
            }
        }
        Ok(best)
    }

    async fn count(&self) -> Result<usize, MxShieldError> {
        let mut conn = self.conn().await?;
        let len: usize = tokio::time::timeout(REDIS_TIMEOUT, conn.hlen(self.hashes_key()))
            .await
            .map_err(|_| MxShieldError::Store("redis fuzzy hlen timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis fuzzy hlen failed: {err}")))?;
        Ok(len)
    }
}

/// ScoringEngine Rule detecting near-duplicate spam via SimHash fuzzy body hashing.
pub struct FuzzyRule {
    config: BayesConfig,
    store: Arc<dyn FuzzyStore>,
}

impl std::fmt::Debug for FuzzyRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FuzzyRule")
            .field("enabled", &self.config.fuzzy_enabled)
            .field("max_distance", &self.config.fuzzy_max_distance)
            .finish_non_exhaustive()
    }
}

impl FuzzyRule {
    /// Construct a FuzzyRule backed by a FuzzyStore.
    pub fn new(config: BayesConfig, store: Arc<dyn FuzzyStore>) -> Self {
        Self { config, store }
    }
}

#[async_trait]
impl Rule for FuzzyRule {
    fn name(&self) -> &'static str {
        "fuzzy_simhash"
    }

    #[tracing::instrument(skip(self, ctx))]
    async fn evaluate(&self, ctx: &ScanContext) -> Result<Vec<SymbolHit>, MxShieldError> {
        if !self.config.fuzzy_enabled {
            return Ok(Vec::new());
        }
        let body = ctx.message.combined_text();
        if body.trim().len() < 16 {
            return Ok(Vec::new());
        }
        let fp = simhash_text(&body);
        if fp == 0 {
            return Ok(Vec::new());
        }
        if let Some(hit) = self
            .store
            .find_nearest(fp, self.config.fuzzy_max_distance)
            .await?
        {
            // Signed weights: positive = known spam, negative = known ham
            // (recorded via /v1/fuzzy with a negative weight). Zero falls
            // back to the configured spam weight.
            let score = if hit.weight == 0.0 {
                self.config.fuzzy_weight
            } else {
                hit.weight
            };
            let (symbol, kind) = if score < 0.0 {
                ("FUZZY_HAM", "ham")
            } else {
                ("FUZZY_DENIED", "spam")
            };
            return Ok(vec![SymbolHit::new(
                symbol,
                score,
                format!(
                    "Near-duplicate {kind} body matched SimHash {:016x} (distance={})",
                    hit.matched_hash, hit.distance
                ),
            )
            .with_option(format!("dist={}", hit.distance))
            .with_option(hit.label)]);
        }
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::ScanContext;

    #[tokio::test]
    async fn file_fuzzy_store_persists_and_ham_weight_subtracts() {
        let dir = std::env::temp_dir().join(format!("mxshield-fuzzy-{}", std::process::id()));
        let path = dir.join("fuzzy.json");
        let body = "quarterly meeting notes and project status update for the whole team";
        let hash = simhash_text(body);
        {
            let store = FileFuzzyStore::new(&path).expect("open");
            store.record(hash, "ham_fuzzy", -4.0).await.expect("record");
        }
        let reopened = Arc::new(FileFuzzyStore::new(&path).expect("reopen"));
        assert_eq!(reopened.count().await.expect("count"), 1);

        let rule = FuzzyRule::new(BayesConfig::default(), reopened);
        let raw = format!("From: a@corp.org\r\nSubject: notes\r\n\r\n{body}\r\n");
        let ctx = ScanContext::from_raw(raw.into_bytes()).expect("ctx");
        let hits = rule.evaluate(&ctx).await.expect("eval");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "FUZZY_HAM");
        assert!((hits[0].score + 4.0).abs() < 0.001);
        let _ = std::fs::remove_dir_all(dir);
    }
}
