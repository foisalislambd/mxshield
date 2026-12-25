use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::core::MxShieldError;
use async_trait::async_trait;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};

/// Global Bayes namespace key.
pub const GLOBAL_SCOPE: &str = "global";

const REDIS_TIMEOUT: Duration = Duration::from_secs(3);

/// Aggregate document counts stored in a Bayesian backend.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct BayesTotals {
    pub spam_docs: u64,
    pub ham_docs: u64,
}

/// Per-token spam and ham occurrence counts.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct TokenCounts {
    pub spam: u64,
    pub ham: u64,
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Pluggable persistence backend for Bayesian token frequencies (supports global & per-user scopes,
/// token TTL expiration, and cardinality capping).
#[async_trait]
pub trait BayesStore: Send + Sync {
    /// Record a learned spam or ham document and increment its token counts in the given scope.
    async fn learn(
        &self,
        scope: &str,
        is_spam: bool,
        tokens: &[String],
    ) -> Result<BayesTotals, MxShieldError> {
        self.learn_at(scope, is_spam, tokens, current_unix_secs())
            .await
    }

    /// Record a learned spam or ham document at an explicit unix timestamp (for deterministic TTL expiry).
    async fn learn_at(
        &self,
        scope: &str,
        is_spam: bool,
        tokens: &[String],
        now_unix: u64,
    ) -> Result<BayesTotals, MxShieldError>;

    /// Fetch spam/ham counts for a batch of tokens in the given scope.
    async fn get_token_counts(
        &self,
        scope: &str,
        tokens: &[String],
    ) -> Result<HashMap<String, TokenCounts>, MxShieldError>;

    /// Fetch total learned spam and ham document counts in the given scope.
    async fn get_totals(&self, scope: &str) -> Result<BayesTotals, MxShieldError>;

    /// Expire tokens older than `now_unix - ttl_secs` and prune least-recently-seen tokens
    /// if the scope exceeds `max_tokens`. Returns the number of tokens removed.
    async fn expire_tokens(
        &self,
        scope: &str,
        now_unix: u64,
        ttl_secs: u64,
        max_tokens: usize,
    ) -> Result<u64, MxShieldError>;
}

/// Thread-safe in-memory BayesStore with per-token last-seen timestamps for TTL & LRU expiry.
#[derive(Debug, Default)]
pub struct InMemoryBayesStore {
    scopes: RwLock<HashMap<String, InMemoryScope>>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct StoredToken {
    counts: TokenCounts,
    last_seen_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct InMemoryScope {
    totals: BayesTotals,
    tokens: HashMap<String, StoredToken>,
}

impl InMemoryBayesStore {
    /// Return the number of distinct tokens currently stored in `scope`.
    pub fn token_count(&self, scope: &str) -> usize {
        self.scopes
            .read()
            .ok()
            .and_then(|g| g.get(scope).map(|s| s.tokens.len()))
            .unwrap_or(0)
    }
}

#[async_trait]
impl BayesStore for InMemoryBayesStore {
    async fn learn_at(
        &self,
        scope: &str,
        is_spam: bool,
        tokens: &[String],
        now_unix: u64,
    ) -> Result<BayesTotals, MxShieldError> {
        let mut guard = self
            .scopes
            .write()
            .map_err(|_| MxShieldError::Store("in-memory bayes lock poisoned".into()))?;
        let state = guard.entry(scope.to_string()).or_default();
        if is_spam {
            state.totals.spam_docs += 1;
        } else {
            state.totals.ham_docs += 1;
        }
        for tok in tokens {
            let entry = state.tokens.entry(tok.clone()).or_default();
            if is_spam {
                entry.counts.spam += 1;
            } else {
                entry.counts.ham += 1;
            }
            entry.last_seen_unix = entry.last_seen_unix.max(now_unix);
        }
        Ok(state.totals)
    }

    async fn get_token_counts(
        &self,
        scope: &str,
        tokens: &[String],
    ) -> Result<HashMap<String, TokenCounts>, MxShieldError> {
        let guard = self
            .scopes
            .read()
            .map_err(|_| MxShieldError::Store("in-memory bayes lock poisoned".into()))?;
        let mut out = HashMap::with_capacity(tokens.len());
        if let Some(state) = guard.get(scope) {
            for tok in tokens {
                if let Some(stored) = state.tokens.get(tok) {
                    out.insert(tok.clone(), stored.counts);
                }
            }
        }
        Ok(out)
    }

    async fn get_totals(&self, scope: &str) -> Result<BayesTotals, MxShieldError> {
        let guard = self
            .scopes
            .read()
            .map_err(|_| MxShieldError::Store("in-memory bayes lock poisoned".into()))?;
        Ok(guard
            .get(scope)
            .map_or(BayesTotals::default(), |s| s.totals))
    }

    async fn expire_tokens(
        &self,
        scope: &str,
        now_unix: u64,
        ttl_secs: u64,
        max_tokens: usize,
    ) -> Result<u64, MxShieldError> {
        let mut guard = self
            .scopes
            .write()
            .map_err(|_| MxShieldError::Store("in-memory bayes lock poisoned".into()))?;
        let Some(state) = guard.get_mut(scope) else {
            return Ok(0);
        };

        let mut removed = 0u64;
        if ttl_secs > 0 {
            let cutoff = now_unix.saturating_sub(ttl_secs);
            let before = state.tokens.len();
            state.tokens.retain(|_, v| v.last_seen_unix >= cutoff);
            removed += (before - state.tokens.len()) as u64;
        }

        if max_tokens > 0 && state.tokens.len() > max_tokens {
            // Evict oldest / least informative (common) tokens first, modeled on Rspamd bayes_expiry.lua
            let excess = state.tokens.len() - max_tokens;
            let mut order: Vec<(String, u64, u64)> = state
                .tokens
                .iter()
                .map(|(k, v)| {
                    let diff = v.counts.spam.abs_diff(v.counts.ham);
                    (k.clone(), v.last_seen_unix, diff)
                })
                .collect();
            order.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)));
            for (tok, _, _) in order.into_iter().take(excess) {
                if state.tokens.remove(&tok).is_some() {
                    removed += 1;
                }
            }
        }

        Ok(removed)
    }
}

/// Valkey / Redis backed BayesStore using hash maps and a sorted-set timestamp index for TTL expiry.
#[derive(Debug, Clone)]
pub struct RedisBayesStore {
    client: redis::Client,
    key_prefix: String,
    default_ttl_secs: i64,
}

impl RedisBayesStore {
    /// Connect to a Valkey or Redis URL (e.g. redis://127.0.0.1:6379/0).
    pub fn new(redis_url: &str, key_prefix: impl Into<String>) -> Result<Self, MxShieldError> {
        let client = redis::Client::open(redis_url)
            .map_err(|err| MxShieldError::Store(format!("redis client init failed: {err}")))?;
        Ok(Self {
            client,
            key_prefix: key_prefix.into(),
            default_ttl_secs: 30 * 86_400,
        })
    }

    fn totals_key(&self, scope: &str) -> String {
        format!("{}:{scope}:totals", self.key_prefix)
    }

    fn spam_tokens_key(&self, scope: &str) -> String {
        format!("{}:{scope}:spam_tokens", self.key_prefix)
    }

    fn ham_tokens_key(&self, scope: &str) -> String {
        format!("{}:{scope}:ham_tokens", self.key_prefix)
    }

    fn token_ts_key(&self, scope: &str) -> String {
        format!("{}:{scope}:token_ts", self.key_prefix)
    }

    async fn conn(&self) -> Result<redis::aio::MultiplexedConnection, MxShieldError> {
        tokio::time::timeout(
            REDIS_TIMEOUT,
            self.client.get_multiplexed_async_connection(),
        )
        .await
        .map_err(|_| MxShieldError::Store("redis connect timed out".into()))?
        .map_err(|err| MxShieldError::Store(format!("redis connect failed: {err}")))
    }
}

#[async_trait]
impl BayesStore for RedisBayesStore {
    async fn learn_at(
        &self,
        scope: &str,
        is_spam: bool,
        tokens: &[String],
        now_unix: u64,
    ) -> Result<BayesTotals, MxShieldError> {
        let mut conn = self.conn().await?;
        let totals_key = self.totals_key(scope);
        let token_key = if is_spam {
            self.spam_tokens_key(scope)
        } else {
            self.ham_tokens_key(scope)
        };
        let ts_key = self.token_ts_key(scope);
        let doc_field = if is_spam { "spam" } else { "ham" };

        let mut pipe = redis::pipe();
        pipe.hincr(&totals_key, doc_field, 1_i64);
        for tok in tokens {
            pipe.hincr(&token_key, tok, 1_i64);
            pipe.zadd(&ts_key, tok, now_unix as f64);
        }
        if self.default_ttl_secs > 0 {
            pipe.expire(&token_key, self.default_ttl_secs);
            pipe.expire(&ts_key, self.default_ttl_secs);
        }
        tokio::time::timeout(REDIS_TIMEOUT, pipe.query_async::<()>(&mut conn))
            .await
            .map_err(|_| MxShieldError::Store("redis bayes learn timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis bayes learn failed: {err}")))?;

        self.get_totals(scope).await
    }

    async fn get_token_counts(
        &self,
        scope: &str,
        tokens: &[String],
    ) -> Result<HashMap<String, TokenCounts>, MxShieldError> {
        if tokens.is_empty() {
            return Ok(HashMap::new());
        }
        let mut conn = self.conn().await?;
        let spam_vals: Vec<Option<u64>> = tokio::time::timeout(
            REDIS_TIMEOUT,
            conn.hget(self.spam_tokens_key(scope), tokens),
        )
        .await
        .map_err(|_| MxShieldError::Store("redis bayes spam hget timed out".into()))?
        .map_err(|err| MxShieldError::Store(format!("redis bayes spam hget failed: {err}")))?;

        let ham_vals: Vec<Option<u64>> =
            tokio::time::timeout(REDIS_TIMEOUT, conn.hget(self.ham_tokens_key(scope), tokens))
                .await
                .map_err(|_| MxShieldError::Store("redis bayes ham hget timed out".into()))?
                .map_err(|err| {
                    MxShieldError::Store(format!("redis bayes ham hget failed: {err}"))
                })?;

        let mut out = HashMap::with_capacity(tokens.len());
        for (idx, tok) in tokens.iter().enumerate() {
            let spam = spam_vals.get(idx).copied().flatten().unwrap_or(0);
            let ham = ham_vals.get(idx).copied().flatten().unwrap_or(0);
            if spam > 0 || ham > 0 {
                out.insert(tok.clone(), TokenCounts { spam, ham });
            }
        }
        Ok(out)
    }

    async fn get_totals(&self, scope: &str) -> Result<BayesTotals, MxShieldError> {
        let mut conn = self.conn().await?;
        let (spam_docs, ham_docs): (Option<u64>, Option<u64>) = tokio::time::timeout(
            REDIS_TIMEOUT,
            conn.hget(self.totals_key(scope), &["spam", "ham"]),
        )
        .await
        .map_err(|_| MxShieldError::Store("redis bayes totals timed out".into()))?
        .map_err(|err| MxShieldError::Store(format!("redis bayes totals failed: {err}")))?;

        Ok(BayesTotals {
            spam_docs: spam_docs.unwrap_or(0),
            ham_docs: ham_docs.unwrap_or(0),
        })
    }

    async fn expire_tokens(
        &self,
        scope: &str,
        now_unix: u64,
        ttl_secs: u64,
        max_tokens: usize,
    ) -> Result<u64, MxShieldError> {
        let mut conn = self.conn().await?;
        let ts_key = self.token_ts_key(scope);
        let spam_key = self.spam_tokens_key(scope);
        let ham_key = self.ham_tokens_key(scope);

        let mut stale: Vec<String> = Vec::new();
        if ttl_secs > 0 {
            let cutoff = now_unix.saturating_sub(ttl_secs) as f64;
            let expired: Vec<String> = tokio::time::timeout(
                REDIS_TIMEOUT,
                conn.zrangebyscore(&ts_key, f64::NEG_INFINITY, cutoff),
            )
            .await
            .map_err(|_| MxShieldError::Store("redis bayes expire zrange timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis bayes expire failed: {err}")))?;
            stale.extend(expired);
        }

        if max_tokens > 0 {
            let total: usize = tokio::time::timeout(REDIS_TIMEOUT, conn.zcard(&ts_key))
                .await
                .map_err(|_| MxShieldError::Store("redis bayes zcard timed out".into()))?
                .map_err(|err| MxShieldError::Store(format!("redis bayes zcard failed: {err}")))?;
            if total > max_tokens {
                let excess = isize::try_from(total - max_tokens).unwrap_or(isize::MAX);
                let oldest: Vec<String> =
                    tokio::time::timeout(REDIS_TIMEOUT, conn.zrange(&ts_key, 0, excess - 1))
                        .await
                        .map_err(|_| MxShieldError::Store("redis bayes zrange timed out".into()))?
                        .map_err(|err| {
                            MxShieldError::Store(format!("redis bayes zrange failed: {err}"))
                        })?;
                stale.extend(oldest);
            }
        }

        if stale.is_empty() {
            return Ok(0);
        }

        let mut pipe = redis::pipe();
        for tok in &stale {
            pipe.hdel(&spam_key, tok);
            pipe.hdel(&ham_key, tok);
            pipe.zrem(&ts_key, tok);
        }
        tokio::time::timeout(REDIS_TIMEOUT, pipe.query_async::<()>(&mut conn))
            .await
            .map_err(|_| MxShieldError::Store("redis bayes prune pipe timed out".into()))?
            .map_err(|err| MxShieldError::Store(format!("redis bayes prune failed: {err}")))?;

        Ok(stale.len() as u64)
    }
}

/// Persistent file-backed BayesStore: whole state as JSON at `path`,
/// rewritten atomically (tmp + rename) on every learn/expire. Suitable for
/// single-node deployments; use Redis/Valkey for multi-node. A corrupt
/// existing file is a hard startup error, never silently discarded.
#[derive(Debug)]
pub struct FileBayesStore {
    path: std::path::PathBuf,
    scopes: RwLock<HashMap<String, InMemoryScope>>,
}

impl FileBayesStore {
    /// Open (or create) the Bayes file at `path`, creating parent dirs.
    pub fn new(path: impl Into<std::path::PathBuf>) -> Result<Self, MxShieldError> {
        let path = path.into();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let scopes = if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            if raw.trim().is_empty() {
                HashMap::new()
            } else {
                serde_json::from_str(&raw).map_err(|err| {
                    MxShieldError::Store(format!("corrupt bayes file {}: {err}", path.display()))
                })?
            }
        } else {
            HashMap::new()
        };
        Ok(Self {
            path,
            scopes: RwLock::new(scopes),
        })
    }

    fn persist(&self, scopes: &HashMap<String, InMemoryScope>) -> Result<(), MxShieldError> {
        let tmp = self.path.with_extension("json.tmp");
        let raw = serde_json::to_string(scopes)
            .map_err(|err| MxShieldError::Store(format!("bayes serialize failed: {err}")))?;
        std::fs::write(&tmp, raw)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[async_trait]
impl BayesStore for FileBayesStore {
    async fn learn_at(
        &self,
        scope: &str,
        is_spam: bool,
        tokens: &[String],
        now_unix: u64,
    ) -> Result<BayesTotals, MxShieldError> {
        let mut guard = self
            .scopes
            .write()
            .map_err(|_| MxShieldError::Store("file bayes lock poisoned".into()))?;
        let mut next = guard.clone();
        let state = next.entry(scope.to_string()).or_default();
        if is_spam {
            state.totals.spam_docs += 1;
        } else {
            state.totals.ham_docs += 1;
        }
        for tok in tokens {
            let entry = state.tokens.entry(tok.clone()).or_default();
            if is_spam {
                entry.counts.spam += 1;
            } else {
                entry.counts.ham += 1;
            }
            entry.last_seen_unix = entry.last_seen_unix.max(now_unix);
        }
        let totals = state.totals;
        self.persist(&next)?;
        *guard = next;
        Ok(totals)
    }

    async fn get_token_counts(
        &self,
        scope: &str,
        tokens: &[String],
    ) -> Result<HashMap<String, TokenCounts>, MxShieldError> {
        let guard = self
            .scopes
            .read()
            .map_err(|_| MxShieldError::Store("file bayes lock poisoned".into()))?;
        let mut out = HashMap::with_capacity(tokens.len());
        if let Some(state) = guard.get(scope) {
            for tok in tokens {
                if let Some(stored) = state.tokens.get(tok) {
                    out.insert(tok.clone(), stored.counts);
                }
            }
        }
        Ok(out)
    }

    async fn get_totals(&self, scope: &str) -> Result<BayesTotals, MxShieldError> {
        let guard = self
            .scopes
            .read()
            .map_err(|_| MxShieldError::Store("file bayes lock poisoned".into()))?;
        Ok(guard
            .get(scope)
            .map_or(BayesTotals::default(), |s| s.totals))
    }

    async fn expire_tokens(
        &self,
        scope: &str,
        now_unix: u64,
        ttl_secs: u64,
        max_tokens: usize,
    ) -> Result<u64, MxShieldError> {
        let mut guard = self
            .scopes
            .write()
            .map_err(|_| MxShieldError::Store("file bayes lock poisoned".into()))?;
        let mut next = guard.clone();
        let Some(state) = next.get_mut(scope) else {
            return Ok(0);
        };
        let mut removed = 0u64;
        if ttl_secs > 0 {
            let cutoff = now_unix.saturating_sub(ttl_secs);
            let before = state.tokens.len();
            state.tokens.retain(|_, v| v.last_seen_unix >= cutoff);
            removed += (before - state.tokens.len()) as u64;
        }
        if max_tokens > 0 && state.tokens.len() > max_tokens {
            let excess = state.tokens.len() - max_tokens;
            let mut order: Vec<(String, u64)> = state
                .tokens
                .iter()
                .map(|(k, v)| (k.clone(), v.last_seen_unix))
                .collect();
            order.sort_by_key(|(_, ts)| *ts);
            for (tok, _) in order.into_iter().take(excess) {
                if state.tokens.remove(&tok).is_some() {
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            self.persist(&next)?;
            *guard = next;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod file_store_tests {
    use super::*;

    #[tokio::test]
    async fn file_bayes_store_persists_across_reopen() {
        let dir = std::env::temp_dir().join(format!("mxshield_bayes_{}", std::process::id()));
        let path = dir.join("bayes.json");
        let _ = std::fs::remove_dir_all(&dir);
        {
            let store = FileBayesStore::new(&path).expect("open");
            let totals = store
                .learn("global", true, &["jackpot".to_string()])
                .await
                .expect("learn spam");
            assert_eq!(totals.spam_docs, 1);
            store
                .learn("alice@example.com", false, &["meeting".to_string()])
                .await
                .expect("learn ham");
        }
        let reopened = FileBayesStore::new(&path).expect("reopen");
        assert_eq!(reopened.get_totals("global").await.expect("t").spam_docs, 1);
        assert_eq!(
            reopened
                .get_totals("alice@example.com")
                .await
                .expect("t")
                .ham_docs,
            1
        );
        let counts = reopened
            .get_token_counts("global", &["jackpot".to_string()])
            .await
            .expect("counts");
        assert_eq!(counts["jackpot"].spam, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
