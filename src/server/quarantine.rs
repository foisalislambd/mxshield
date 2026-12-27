//! Quarantine store: held messages from `quarantine` verdicts, with
//! list/get/release/delete. Persisted as `<id>.eml` + `<id>.json` when a
//! directory is configured, in-memory otherwise. Release returns the raw
//! message to the caller (mailox/mxwire) for reinjection; mxshield itself
//! never delivers mail.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::core::config::QuarantineConfig;
use crate::core::{MxShieldError, ScanContext, ScanVerdict};

/// One held message (metadata; raw bytes stored alongside).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub sender: String,
    pub recipients: Vec<String>,
    pub subject: String,
    pub message_id: Option<String>,
    pub score: f64,
    pub action: String,
    pub reason: String,
    pub symbols: Vec<String>,
    pub raw_size_bytes: usize,
    pub released: bool,
    pub created_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_at_unix: Option<u64>,
}

struct Stored {
    item: QuarantineItem,
    raw: Vec<u8>,
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never dump raw message bytes into logs.
        f.debug_struct("Stored")
            .field("item", &self.item)
            .field("raw_len", &self.raw.len())
            .finish()
    }
}

/// Thread-safe quarantine store.
#[derive(Debug)]
pub struct QuarantineStore {
    config: QuarantineConfig,
    items: RwLock<HashMap<String, Stored>>,
    counter: AtomicU64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

impl QuarantineStore {
    /// Open the store, loading any persisted items from the configured dir.
    pub fn new(config: QuarantineConfig) -> Result<Self, MxShieldError> {
        let mut items = HashMap::new();
        if let Some(dir) = &config.dir {
            std::fs::create_dir_all(dir)?;
            for entry in std::fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "json") {
                    let raw_meta = std::fs::read_to_string(&path)?;
                    let item: QuarantineItem = serde_json::from_str(&raw_meta).map_err(|err| {
                        MxShieldError::Store(format!(
                            "corrupt quarantine metadata {}: {err}",
                            path.display()
                        ))
                    })?;
                    let eml = PathBuf::from(dir).join(format!("{}.eml", item.id));
                    if let Ok(raw) = std::fs::read(&eml) {
                        items.insert(item.id.clone(), Stored { item, raw });
                    }
                }
            }
        }
        Ok(Self {
            config,
            items: RwLock::new(items),
            counter: AtomicU64::new(0),
        })
    }

    /// Whether storing is enabled.
    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    fn persist(&self, stored: &Stored) -> Result<(), MxShieldError> {
        if let Some(dir) = &self.config.dir {
            let dir = PathBuf::from(dir);
            std::fs::write(dir.join(format!("{}.eml", stored.item.id)), &stored.raw)?;
            let meta = serde_json::to_string(&stored.item)
                .map_err(|err| MxShieldError::Store(err.to_string()))?;
            let tmp = dir.join(format!("{}.json.tmp", stored.item.id));
            std::fs::write(&tmp, meta)?;
            std::fs::rename(&tmp, dir.join(format!("{}.json", stored.item.id)))?;
        }
        Ok(())
    }

    fn remove_files(&self, id: &str) {
        if let Some(dir) = &self.config.dir {
            let dir = PathBuf::from(dir);
            let _ = std::fs::remove_file(dir.join(format!("{id}.eml")));
            let _ = std::fs::remove_file(dir.join(format!("{id}.json")));
        }
    }

    /// Store a quarantined message; returns its id.
    pub fn store(&self, ctx: &ScanContext, verdict: &ScanVerdict) -> Result<String, MxShieldError> {
        let seq = self.counter.fetch_add(1, Ordering::Relaxed);
        let mut hasher = Sha256::new();
        hasher.update(&ctx.raw_message);
        hasher.update(seq.to_be_bytes());
        hasher.update(now_unix().to_be_bytes());
        let digest = format!("{:x}", hasher.finalize());
        let id = format!("q{}-{}", now_unix(), &digest[..16]);
        let item = QuarantineItem {
            id: id.clone(),
            sender: ctx
                .envelope_from
                .clone()
                .or_else(|| ctx.message.from.clone())
                .unwrap_or_default(),
            recipients: if ctx.envelope_to.is_empty() {
                ctx.message.to.clone()
            } else {
                ctx.envelope_to.clone()
            },
            subject: ctx.message.subject.clone().unwrap_or_default(),
            message_id: ctx.message.message_id.clone(),
            score: verdict.score,
            action: verdict.action.as_str().to_string(),
            reason: verdict.reason.clone(),
            symbols: verdict.symbols.iter().map(|s| s.name.clone()).collect(),
            raw_size_bytes: ctx.raw_message.len(),
            released: false,
            created_at_unix: now_unix(),
            released_at_unix: None,
        };
        let stored = Stored {
            item,
            raw: ctx.raw_message.clone(),
        };
        self.persist(&stored)?;
        let mut guard = self
            .items
            .write()
            .map_err(|_| MxShieldError::Store("quarantine lock poisoned".into()))?;
        guard.insert(id.clone(), stored);
        // Evict oldest beyond max_items.
        if self.config.max_items > 0 {
            while guard.len() > self.config.max_items {
                let oldest = guard
                    .values()
                    .min_by_key(|s| s.item.created_at_unix)
                    .map(|s| s.item.id.clone());
                match oldest {
                    Some(old) if old != id => {
                        guard.remove(&old);
                        drop(guard);
                        self.remove_files(&old);
                        guard = self
                            .items
                            .write()
                            .map_err(|_| MxShieldError::Store("quarantine lock poisoned".into()))?;
                    }
                    _ => break,
                }
            }
        }
        Ok(id)
    }

    /// All items, newest first (metadata only).
    pub fn list(&self) -> Vec<QuarantineItem> {
        let mut out: Vec<QuarantineItem> = self
            .items
            .read()
            .map(|g| g.values().map(|s| s.item.clone()).collect())
            .unwrap_or_default();
        out.sort_by_key(|i| std::cmp::Reverse(i.created_at_unix));
        out
    }

    /// One item plus its raw message, base64-encoded.
    pub fn get(&self, id: &str) -> Option<(QuarantineItem, String)> {
        if !valid_id(id) {
            return None;
        }
        self.items.read().ok()?.get(id).map(|s| {
            (
                s.item.clone(),
                base64::engine::general_purpose::STANDARD.encode(&s.raw),
            )
        })
    }

    /// Mark released and return item + raw base64 for caller reinjection.
    /// Idempotent: releasing twice returns the same payload.
    pub fn release(&self, id: &str) -> Result<Option<(QuarantineItem, String)>, MxShieldError> {
        Ok(self
            .release_once(id)?
            .map(|(item, raw, _first)| (item, raw)))
    }

    /// Like [`Self::release`], plus whether this call was the first
    /// release (`true`) — the caller trains Bayes ham exactly once.
    pub fn release_once(
        &self,
        id: &str,
    ) -> Result<Option<(QuarantineItem, String, bool)>, MxShieldError> {
        if !valid_id(id) {
            return Ok(None);
        }
        let mut guard = self
            .items
            .write()
            .map_err(|_| MxShieldError::Store("quarantine lock poisoned".into()))?;
        let Some(stored) = guard.get_mut(id) else {
            return Ok(None);
        };
        // (first-release flag is computed below)
        if !stored.item.released {
            stored.item.released = true;
            stored.item.released_at_unix = Some(now_unix());
            let snapshot = Stored {
                item: stored.item.clone(),
                raw: stored.raw.clone(),
            };
            drop(guard);
            self.persist(&snapshot)?;
            return Ok(Some((
                snapshot.item,
                base64::engine::general_purpose::STANDARD.encode(&snapshot.raw),
                true,
            )));
        }
        Ok(Some((
            stored.item.clone(),
            base64::engine::general_purpose::STANDARD.encode(&stored.raw),
            false,
        )))
    }

    /// Delete an item permanently. Returns false when unknown.
    pub fn delete(&self, id: &str) -> bool {
        if !valid_id(id) {
            return false;
        }
        let removed = self.items.write().is_ok_and(|mut g| g.remove(id).is_some());
        if removed {
            self.remove_files(id);
        }
        removed
    }
}
