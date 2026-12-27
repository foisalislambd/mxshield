//! Standalone axum HTTP scan/learn/fuzzy API (Rspamd /checkv2 compatible),
//! Prometheus /metrics, and Sendmail/Postfix Milter TCP server for mxshield.

pub mod milter;
pub mod quarantine;

pub use quarantine::{QuarantineItem, QuarantineStore};

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::auth::{AuthAndReputationRule, DnsResolver, HickoryDnsResolver};
use crate::bayes::{
    simhash_text, BayesClassifier, BayesRule, BayesStore, FileBayesStore, FileFuzzyStore,
    FuzzyRule, FuzzyStore, InMemoryBayesStore, InMemoryFuzzyStore, RedisBayesStore,
    RedisFuzzyStore,
};
use crate::core::config::{MxShieldConfig, SettingsConfig, SpamSettings, ThresholdsConfig};
use crate::core::{
    Action, MxShieldError, ParsedMessage, RuleRegistry, ScanContext, ScanVerdict, ScoringEngine,
    SettingsStore, UserSettingsRule,
};
use crate::guard::{
    register_outbound_message_id, GuardRule, GuardStore, InMemoryGuardStore, RedisGuardStore,
};
use crate::inspect::{ClamAvRule, InspectRule};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Atomic runtime metrics exposed via /v1/stats and Prometheus /metrics.
#[derive(Debug, Default)]
pub struct ScanStats {
    pub scans_total: AtomicU64,
    pub accept_total: AtomicU64,
    pub add_header_total: AtomicU64,
    pub greylist_total: AtomicU64,
    pub soft_reject_total: AtomicU64,
    pub quarantine_total: AtomicU64,
    pub reject_total: AtomicU64,
    pub scan_duration_micros_total: AtomicU64,
    pub bayes_spam_classifications: AtomicU64,
    pub bayes_ham_classifications: AtomicU64,
    pub clamav_scans_total: AtomicU64,
    pub clamav_errors_total: AtomicU64,
    pub learn_spam_total: AtomicU64,
    pub learn_ham_total: AtomicU64,
    pub fuzzy_adds_total: AtomicU64,
    pub milter_sessions_total: AtomicU64,
    pub symbol_hits: RwLock<HashMap<String, u64>>,
}

impl ScanStats {
    /// Record a completed scan action.
    pub fn record_action(&self, action: Action) {
        self.scans_total.fetch_add(1, Ordering::Relaxed);
        match action {
            Action::Accept => self.accept_total.fetch_add(1, Ordering::Relaxed),
            Action::AddHeader => self.add_header_total.fetch_add(1, Ordering::Relaxed),
            Action::Greylist => self.greylist_total.fetch_add(1, Ordering::Relaxed),
            Action::SoftReject => self.soft_reject_total.fetch_add(1, Ordering::Relaxed),
            Action::Quarantine => self.quarantine_total.fetch_add(1, Ordering::Relaxed),
            Action::Reject => self.reject_total.fetch_add(1, Ordering::Relaxed),
        };
    }

    /// Record a completed scan verdict, latency, symbol hits, Bayes classifications, and ClamAV stats.
    pub fn record_verdict(&self, verdict: &ScanVerdict, elapsed: Duration, clamav_enabled: bool) {
        self.record_action(verdict.action);
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.scan_duration_micros_total
            .fetch_add(micros, Ordering::Relaxed);
        if clamav_enabled {
            self.clamav_scans_total.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut guard) = self.symbol_hits.write() {
            for sym in &verdict.symbols {
                *guard.entry(sym.name.clone()).or_insert(0) += 1;
                if sym.name == "BAYES_SPAM" {
                    self.bayes_spam_classifications
                        .fetch_add(1, Ordering::Relaxed);
                } else if sym.name == "BAYES_HAM" {
                    self.bayes_ham_classifications
                        .fetch_add(1, Ordering::Relaxed);
                } else if sym.name == "CLAMAV_SCAN_FAILED" {
                    self.clamav_errors_total.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Increment Milter TCP session counter.
    pub fn inc_milter_session(&self) {
        self.milter_sessions_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot metrics into a serializable JSON struct.
    pub fn snapshot(&self) -> StatsResponse {
        let scans = self.scans_total.load(Ordering::Relaxed);
        let total_micros = self.scan_duration_micros_total.load(Ordering::Relaxed);
        let avg_scan_latency_ms = if scans > 0 {
            (total_micros as f64 / scans as f64) / 1000.0
        } else {
            0.0
        };
        let symbol_hits = self
            .symbol_hits
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        StatsResponse {
            scans_total: scans,
            accept_total: self.accept_total.load(Ordering::Relaxed),
            add_header_total: self.add_header_total.load(Ordering::Relaxed),
            greylist_total: self.greylist_total.load(Ordering::Relaxed),
            soft_reject_total: self.soft_reject_total.load(Ordering::Relaxed),
            quarantine_total: self.quarantine_total.load(Ordering::Relaxed),
            reject_total: self.reject_total.load(Ordering::Relaxed),
            avg_scan_latency_ms,
            scan_duration_micros_total: total_micros,
            bayes_spam_classifications: self.bayes_spam_classifications.load(Ordering::Relaxed),
            bayes_ham_classifications: self.bayes_ham_classifications.load(Ordering::Relaxed),
            clamav_scans_total: self.clamav_scans_total.load(Ordering::Relaxed),
            clamav_errors_total: self.clamav_errors_total.load(Ordering::Relaxed),
            learn_spam_total: self.learn_spam_total.load(Ordering::Relaxed),
            learn_ham_total: self.learn_ham_total.load(Ordering::Relaxed),
            fuzzy_adds_total: self.fuzzy_adds_total.load(Ordering::Relaxed),
            milter_sessions_total: self.milter_sessions_total.load(Ordering::Relaxed),
            symbol_hits,
        }
    }
}

/// Shared runtime state injected into HTTP and Milter handlers.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<MxShieldConfig>,
    pub engine: Arc<ScoringEngine>,
    pub bayes: Arc<BayesClassifier>,
    pub fuzzy: Arc<dyn FuzzyStore>,
    pub guard_store: Arc<dyn GuardStore>,
    pub quarantine: Arc<QuarantineStore>,
    pub settings: Arc<SettingsStore>,
    pub stats: Arc<ScanStats>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("config", &self.config)
            .field("engine", &self.engine)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// Assemble a complete AppState from configuration and an optional custom DnsResolver.
pub fn build_app_state(
    config: MxShieldConfig,
    dns: Option<Arc<dyn DnsResolver>>,
) -> Result<AppState, MxShieldError> {
    config.validate()?;

    // Persistence precedence: Redis/Valkey > on-disk file > in-memory.
    let bayes_store: Arc<dyn BayesStore> = match (&config.bayes.redis_url, &config.bayes.path) {
        (Some(url), _) => Arc::new(RedisBayesStore::new(url, &config.bayes.key_prefix)?),
        (None, Some(path)) => Arc::new(FileBayesStore::new(path.clone())?),
        (None, None) => {
            tracing::warn!(
                "Bayes is in-memory only; set bayes.path / MXSHIELD_BAYES_PATH or redis_url to persist training"
            );
            Arc::new(InMemoryBayesStore::default())
        }
    };
    let bayes = Arc::new(BayesClassifier::new(config.bayes.clone(), bayes_store));

    let fuzzy_store: Arc<dyn FuzzyStore> = match (&config.bayes.redis_url, &config.bayes.fuzzy_path)
    {
        (Some(url), _) => Arc::new(RedisFuzzyStore::new(url, &config.bayes.fuzzy_key_prefix)?),
        (None, Some(path)) => Arc::new(FileFuzzyStore::new(path.clone())?),
        (None, None) => Arc::new(InMemoryFuzzyStore::default()),
    };

    let guard_store: Arc<dyn GuardStore> = match &config.bayes.redis_url {
        Some(url) => Arc::new(RedisGuardStore::new(url, "mxshield:guard")?),
        None => Arc::new(InMemoryGuardStore::default()),
    };

    let dns_resolver: Arc<dyn DnsResolver> = match dns {
        Some(custom) => custom,
        None => Arc::new(HickoryDnsResolver::from_system_conf()?),
    };

    let settings = Arc::new(SettingsStore::new(config.settings.clone())?);
    let mut engine = ScoringEngine::new(config.thresholds.clone(), config.weights.clone())
        .with_force_actions(config.force_actions.clone())
        .with_settings(Arc::clone(&settings));
    engine.add_rule(Arc::new(UserSettingsRule::new(Arc::clone(&settings))));
    engine.add_rule(Arc::new(RuleRegistry::with_builtin_rules()));
    engine.add_rule(Arc::new(GuardRule::new(
        config.guard.clone(),
        Arc::clone(&guard_store),
    )));
    engine.add_rule(Arc::new(AuthAndReputationRule::new(
        config.auth.clone(),
        dns_resolver,
    )));
    engine.add_rule(Arc::new(BayesRule::new(
        config.bayes.clone(),
        Arc::clone(&bayes),
    )));
    engine.add_rule(Arc::new(FuzzyRule::new(
        config.bayes.clone(),
        Arc::clone(&fuzzy_store),
    )));
    engine.add_rule(Arc::new(InspectRule::new(config.inspect.clone())));

    if config.clamav.enabled {
        engine.add_rule(Arc::new(ClamAvRule::new(config.clamav.clone())));
    }

    let quarantine = Arc::new(QuarantineStore::new(config.quarantine.clone())?);
    Ok(AppState {
        quarantine,
        settings,
        config: Arc::new(config),
        engine: Arc::new(engine),
        bayes,
        fuzzy: fuzzy_store,
        guard_store,
        stats: Arc::new(ScanStats::default()),
    })
}

/// Build the axum Router exposing Rspamd-compatible /checkv2, /v1/* endpoints, and /metrics.
pub fn build_router(state: AppState) -> Router {
    // Axum's default 2 MiB body limit would silently 413 real mail; allow
    // max_message_bytes plus base64-envelope overhead (~4/3 + slack).
    let body_limit = state
        .config
        .server
        .max_message_bytes
        .saturating_mul(4)
        .saturating_div(3)
        .saturating_add(64 * 1024);
    Router::new()
        .route("/healthz", get(handle_health))
        .route("/ping", get(|| async { "pong\n" }))
        .route("/v1/health", get(handle_health))
        .route("/checkv2", post(handle_checkv2))
        .route("/v1/scan", post(handle_v1_scan))
        // Rspamd-compatible learn endpoints (mailox calls these) + /v1 aliases.
        .route("/learnspam", post(handle_learn_spam))
        .route("/learnham", post(handle_learn_ham))
        .route("/v1/learn/spam", post(handle_learn_spam))
        .route("/v1/learn/ham", post(handle_learn_ham))
        .route("/v1/fuzzy", post(handle_fuzzy_add))
        .route("/v1/reply/register", post(handle_reply_register))
        .route("/v1/quarantine", get(handle_quarantine_list))
        .route("/v1/quarantine/{id}", get(handle_quarantine_get))
        .route("/v1/quarantine/{id}", delete(handle_quarantine_delete))
        .route(
            "/v1/quarantine/{id}/release",
            post(handle_quarantine_release),
        )
        .route(
            "/v1/quarantine/{id}/learn-spam",
            post(handle_quarantine_learn_spam),
        )
        // Per-user / per-domain spam settings + custom rules (token-guarded,
        // enforced in scan immediately).
        .route("/v1/settings", get(handle_settings_list))
        .route(
            "/v1/settings/users/{user}",
            get(handle_settings_get_user)
                .put(handle_settings_put_user)
                .delete(handle_settings_delete_user),
        )
        .route(
            "/v1/settings/domains/{domain}",
            get(handle_settings_get_domain)
                .put(handle_settings_put_domain)
                .delete(handle_settings_delete_domain),
        )
        .route("/v1/symbols", get(handle_symbols))
        .route("/v1/stats", get(handle_stats))
        .route("/metrics", get(handle_metrics))
        .layer(DefaultBodyLimit::max(body_limit))
        .with_state(state)
}

/// Start the standalone HTTP server (and optional Milter TCP listener) with graceful shutdown.
pub async fn serve(config: MxShieldConfig) -> Result<(), MxShieldError> {
    config.validate()?;
    let http_bind = config.server.bind.clone();
    let milter_bind = config.server.milter_bind.clone();
    let milter_unix = config.server.milter_unix_socket.clone();
    let state = build_app_state(config, None)?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        tracing::info!("shutdown signal received, draining listeners");
        let _ = shutdown_tx.send(true);
    });

    if let Some(mbind) = milter_bind {
        let mlistener = TcpListener::bind(&mbind).await?;
        tracing::info!(bind = %mbind, "mxshield Milter server listening");
        let mstate = state.clone();
        let mrx = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Err(err) = milter::serve_milter(mlistener, mstate, mrx).await {
                tracing::error!(error = %err, "milter server exited with error");
            }
        });
    }

    #[cfg(unix)]
    if let Some(msock) = milter_unix {
        let _ = std::fs::remove_file(&msock);
        let ulistener = tokio::net::UnixListener::bind(&msock)?;
        tracing::info!(socket = %msock, "mxshield Milter Unix server listening");
        let mstate = state.clone();
        let mrx = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Err(err) = milter::serve_milter_unix(ulistener, mstate, mrx).await {
                tracing::error!(error = %err, "milter unix server exited with error");
            }
        });
    }
    #[cfg(not(unix))]
    let _ = milter_unix;

    let listener = TcpListener::bind(&http_bind).await?;
    tracing::info!(bind = %http_bind, "mxshield HTTP server listening");

    let mut http_rx = shutdown_rx;
    axum::serve(listener, build_router(state))
        .with_graceful_shutdown(async move {
            let _ = http_rx.changed().await;
        })
        .await?;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    hostname: String,
    rules: usize,
    clamav_enabled: bool,
}

async fn handle_health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        hostname: state.config.server.hostname.clone(),
        rules: state.engine.rule_count(),
        clamav_enabled: state.config.clamav.enabled,
    })
}

#[derive(Serialize)]
struct RspamdSymbolEntry {
    name: String,
    score: f64,
    description: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    options: Vec<String>,
}

#[derive(Serialize)]
struct RspamdHeaderVal {
    value: String,
    order: usize,
}

#[derive(Serialize)]
struct RspamdMilterBlock {
    add_headers: HashMap<String, RspamdHeaderVal>,
}

#[derive(Serialize)]
struct RspamdCheckResponse {
    is_skipped: bool,
    score: f64,
    required_score: f64,
    action: &'static str,
    symbols: HashMap<String, RspamdSymbolEntry>,
    milter: RspamdMilterBlock,
    #[serde(rename = "message-id", skip_serializing_if = "Option::is_none")]
    message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quarantine_id: Option<String>,
}

/// JSON envelope accepted alongside raw RFC 5322 bodies (mxwire contract).
/// At least one of `raw_base64` / `raw_message_base64` / `raw_message` /
/// `raw` must be present; envelope fields override HTTP headers.
#[derive(Debug, Default, Deserialize)]
struct ScanEnvelope {
    raw_base64: Option<String>,
    raw_message_base64: Option<String>,
    raw_message: Option<String>,
    raw: Option<String>,
    client_ip: Option<String>,
    ip: Option<String>,
    helo: Option<String>,
    helo_domain: Option<String>,
    mail_from: Option<String>,
    from: Option<String>,
    envelope_from: Option<String>,
    #[serde(default, deserialize_with = "de_string_or_vec")]
    rcpt_to: Vec<String>,
    #[serde(default, deserialize_with = "de_string_or_vec")]
    rcpt: Vec<String>,
    auth_user: Option<String>,
    user: Option<String>,
    authenticated: Option<bool>,
    tls_active: Option<bool>,
}

fn de_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Option::<OneOrMany>::deserialize(deserializer)? {
        Some(OneOrMany::One(v)) => v
            .split(',')
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect(),
        Some(OneOrMany::Many(v)) => v,
        None => Vec::new(),
    })
}

/// Decode a request body into (raw RFC 5322 bytes, optional envelope).
/// Raw bodies pass through untouched. A JSON body without a raw-message
/// field is a 400 — never scanned as if the JSON itself were mail (that
/// silently accepted everything when mxwire posted JSON to a raw endpoint).
fn decode_message_body(
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<(Vec<u8>, Option<ScanEnvelope>), (StatusCode, String)> {
    if body.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "empty message body".into()));
    }
    let content_type = header_str(headers, "content-type").unwrap_or_default();
    let looks_json = content_type.contains("json")
        || body.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{');
    if !looks_json {
        return Ok((body.to_vec(), None));
    }
    let env: ScanEnvelope = serde_json::from_slice(body).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            format!(
                "invalid JSON envelope ({err}); POST raw RFC 5322 bytes or JSON with raw_base64"
            ),
        )
    })?;
    let raw = if let Some(b64) = env.raw_base64.as_ref().or(env.raw_message_base64.as_ref()) {
        base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|err| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("raw_base64 is not valid base64: {err}"),
                )
            })?
    } else if let Some(text) = env.raw_message.as_ref().or(env.raw.as_ref()) {
        text.clone().into_bytes()
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            "JSON envelope missing raw_base64 (or raw_message_base64/raw_message)".into(),
        ));
    };
    if raw.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "empty message in envelope".into()));
    }
    Ok((raw, Some(env)))
}

fn build_scan_context(
    state: &AppState,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<ScanContext, (StatusCode, String)> {
    let (raw, envelope) = decode_message_body(headers, body)?;
    if raw.len() > state.config.server.max_message_bytes {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "message exceeds max_message_bytes".into(),
        ));
    }

    let mut ctx =
        ScanContext::from_raw(raw).map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()))?;
    ctx.hostname.clone_from(&state.config.server.hostname);

    if let Some(ip_str) = header_str(headers, "ip").or_else(|| header_str(headers, "x-mxshield-ip"))
    {
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            ctx.client_ip = Some(ip);
        }
    }
    ctx.envelope_from =
        header_str(headers, "from").or_else(|| header_str(headers, "x-mxshield-from"));
    ctx.helo = header_str(headers, "helo").or_else(|| header_str(headers, "x-mxshield-helo"));
    ctx.user = header_str(headers, "user").or_else(|| header_str(headers, "x-mxshield-user"));
    if let Some(rcpt) =
        header_str(headers, "rcpt").or_else(|| header_str(headers, "x-mxshield-rcpt"))
    {
        ctx.envelope_to = rcpt
            .split(',')
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect();
    }
    if header_str(headers, "user").is_some()
        || header_str(headers, "x-mxshield-authenticated")
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
    {
        ctx.authenticated = true;
    }

    // JSON envelope fields win over headers (mxwire sends everything here).
    if let Some(env) = envelope {
        if let Some(ip_str) = env.client_ip.as_deref().or(env.ip.as_deref()) {
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                ctx.client_ip = Some(ip);
            }
        }
        if let Some(from) = env
            .mail_from
            .or(env.envelope_from)
            .or(env.from)
            .filter(|v| !v.trim().is_empty())
        {
            ctx.envelope_from = Some(from);
        }
        if let Some(helo) = env.helo.or(env.helo_domain) {
            ctx.helo = Some(helo);
        }
        let rcpts = if env.rcpt_to.is_empty() {
            env.rcpt
        } else {
            env.rcpt_to
        };
        if !rcpts.is_empty() {
            ctx.envelope_to = rcpts;
        }
        if let Some(user) = env.auth_user.or(env.user).filter(|v| !v.trim().is_empty()) {
            ctx.user = Some(user);
            ctx.authenticated = true;
        }
        if let Some(auth) = env.authenticated {
            ctx.authenticated = auth;
        }
        let _ = env.tls_active;
    }

    Ok(ctx)
}

/// Store the message when the verdict is quarantine; sets quarantine_id.
pub(crate) fn maybe_store_quarantine(
    state: &AppState,
    ctx: &ScanContext,
    verdict: &mut ScanVerdict,
) {
    if verdict.action == Action::Quarantine && state.quarantine.enabled() {
        match state.quarantine.store(ctx, verdict) {
            Ok(id) => verdict.quarantine_id = Some(id),
            Err(err) => tracing::warn!(error = %err, "failed to store quarantined message"),
        }
    }
}

/// Enforce the optional API token on learn/fuzzy/quarantine endpoints.
fn check_api_token(state: &AppState, headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    let Some(expected) = &state.config.server.api_token else {
        return Ok(());
    };
    let presented = header_str(headers, "x-mxshield-token").or_else(|| {
        header_str(headers, "authorization").and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
                .map(str::to_string)
        })
    });
    if presented.as_deref() == Some(expected.as_str()) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            "missing or invalid API token".into(),
        ))
    }
}

#[tracing::instrument(skip(state, headers, body))]
async fn handle_checkv2(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<RspamdCheckResponse>, (StatusCode, String)> {
    let ctx = build_scan_context(&state, &headers, &body)?;
    let msg_id = ctx.message.message_id.clone();
    let started = Instant::now();
    let mut verdict = state
        .engine
        .scan(&ctx)
        .await
        .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    maybe_store_quarantine(&state, &ctx, &mut verdict);
    state
        .stats
        .record_verdict(&verdict, started.elapsed(), state.config.clamav.enabled);
    let _ = state
        .bayes
        .maybe_autolearn(&ctx.message, verdict.score, ctx.user.as_deref())
        .await;
    let quarantine_id = verdict.quarantine_id.clone();

    let mut symbols = HashMap::with_capacity(verdict.symbols.len());
    for hit in verdict.symbols {
        symbols.insert(
            hit.name.clone(),
            RspamdSymbolEntry {
                name: hit.name,
                score: hit.score,
                description: hit.description,
                options: hit.options,
            },
        );
    }

    let mut add_headers = HashMap::with_capacity(verdict.headers.len());
    for (idx, (k, v)) in verdict.headers.into_iter().enumerate() {
        add_headers.insert(
            k,
            RspamdHeaderVal {
                value: v,
                order: idx,
            },
        );
    }

    Ok(Json(RspamdCheckResponse {
        is_skipped: false,
        score: verdict.score,
        required_score: state.engine.thresholds().reject,
        action: verdict.action.as_rspamd_str(),
        symbols,
        milter: RspamdMilterBlock { add_headers },
        message_id: msg_id,
        quarantine_id,
    }))
}

#[tracing::instrument(skip(state, headers, body))]
async fn handle_v1_scan(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<ScanVerdict>, (StatusCode, String)> {
    let ctx = build_scan_context(&state, &headers, &body)?;
    let started = Instant::now();
    let mut verdict = state
        .engine
        .scan(&ctx)
        .await
        .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    maybe_store_quarantine(&state, &ctx, &mut verdict);
    state
        .stats
        .record_verdict(&verdict, started.elapsed(), state.config.clamav.enabled);
    let _ = state
        .bayes
        .maybe_autolearn(&ctx.message, verdict.score, ctx.user.as_deref())
        .await;
    Ok(Json(verdict))
}

#[derive(Serialize)]
struct LearnResponse {
    learned: &'static str,
    scope: String,
    spam_docs: u64,
    ham_docs: u64,
}

async fn handle_learn_spam(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<LearnResponse>, (StatusCode, String)> {
    handle_learn_inner(state, headers, body, true).await
}

async fn handle_learn_ham(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<LearnResponse>, (StatusCode, String)> {
    handle_learn_inner(state, headers, body, false).await
}

async fn handle_learn_inner(
    state: AppState,
    headers: HeaderMap,
    body: Bytes,
    is_spam: bool,
) -> Result<Json<LearnResponse>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    let (raw, envelope) = decode_message_body(&headers, &body)?;
    let parsed =
        ParsedMessage::parse(&raw).map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()))?;
    let user = header_str(&headers, "x-mxshield-user")
        .or_else(|| header_str(&headers, "user"))
        .or_else(|| envelope.and_then(|e| e.auth_user.or(e.user)));
    let scope_label = user.clone().unwrap_or_else(|| "global".into());
    let totals = if is_spam {
        state.stats.learn_spam_total.fetch_add(1, Ordering::Relaxed);
        // Spam learning also feeds the fuzzy hash store, so near-duplicate
        // copies of a learned spam score FUZZY_DENIED on later scans.
        let fp = simhash_text(&parsed.combined_text());
        if fp != 0 {
            let _ = state
                .fuzzy
                .record(fp, "learned_spam", state.config.bayes.fuzzy_weight)
                .await;
        }
        state.bayes.learn_spam(&parsed, user.as_deref()).await
    } else {
        state.stats.learn_ham_total.fetch_add(1, Ordering::Relaxed);
        state.bayes.learn_ham(&parsed, user.as_deref()).await
    }
    .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;

    Ok(Json(LearnResponse {
        learned: if is_spam { "spam" } else { "ham" },
        scope: scope_label,
        spam_docs: totals.spam_docs,
        ham_docs: totals.ham_docs,
    }))
}

#[derive(Serialize)]
struct FuzzyAddResponse {
    hash: String,
    label: String,
    total_hashes: usize,
}

async fn handle_fuzzy_add(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<FuzzyAddResponse>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    let (raw, _envelope) = decode_message_body(&headers, &body)?;
    let parsed =
        ParsedMessage::parse(&raw).map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()))?;
    let fp = simhash_text(&parsed.combined_text());
    let label =
        header_str(&headers, "x-mxshield-fuzzy-label").unwrap_or_else(|| "spam_fuzzy".into());
    let weight = header_str(&headers, "x-mxshield-fuzzy-weight")
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(state.config.bayes.fuzzy_weight);

    state
        .fuzzy
        .record(fp, &label, weight)
        .await
        .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    state.stats.fuzzy_adds_total.fetch_add(1, Ordering::Relaxed);
    let total_hashes = state.fuzzy.count().await.unwrap_or(0);

    Ok(Json(FuzzyAddResponse {
        hash: format!("{fp:016x}"),
        label,
        total_hashes,
    }))
}

#[derive(Serialize)]
struct ReplyRegisterResponse {
    registered: bool,
    message_id: String,
}

async fn handle_reply_register(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ReplyRegisterResponse>, (StatusCode, String)> {
    let msg_id = header_str(&headers, "x-mxshield-message-id")
        .or_else(|| header_str(&headers, "message-id"))
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "missing Message-ID header".into()))?;
    register_outbound_message_id(
        state.guard_store.as_ref(),
        &msg_id,
        state.config.guard.reply_whitelist_ttl_secs,
    )
    .await
    .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;

    Ok(Json(ReplyRegisterResponse {
        registered: true,
        message_id: msg_id,
    }))
}

#[derive(Serialize)]
struct QuarantineListResponse {
    items: Vec<QuarantineItem>,
    total: usize,
}

#[derive(Serialize)]
struct QuarantineItemResponse {
    #[serde(flatten)]
    item: QuarantineItem,
    /// Raw RFC 5322 message, base64. Caller reinjects on release.
    raw_base64: String,
    /// Bayes class trained by this call (`"ham"` on first release).
    #[serde(skip_serializing_if = "Option::is_none")]
    bayes_trained: Option<&'static str>,
    /// Bayes scopes trained (recipient addresses, or `["global"]`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    bayes_scopes: Vec<String>,
}

/// Bayes scopes for a quarantined message: its recipients (per-user
/// classifiers), or the global scope when no recipient is known.
fn quarantine_bayes_scopes(item: &QuarantineItem) -> Vec<Option<String>> {
    let mut scopes: Vec<Option<String>> = Vec::new();
    for rcpt in &item.recipients {
        let addr = crate::core::config::extract_addr(rcpt);
        if addr.contains('@') && !scopes.contains(&Some(addr.clone())) {
            scopes.push(Some(addr));
        }
    }
    if scopes.is_empty() {
        scopes.push(None);
    }
    scopes
}

fn scope_labels(scopes: &[Option<String>]) -> Vec<String> {
    scopes
        .iter()
        .map(|s| s.clone().unwrap_or_else(|| "global".into()))
        .collect()
}

async fn handle_quarantine_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<QuarantineListResponse>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    let items = state.quarantine.list();
    Ok(Json(QuarantineListResponse {
        total: items.len(),
        items,
    }))
}

async fn handle_quarantine_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<QuarantineItemResponse>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    let (item, raw_base64) = state
        .quarantine
        .get(&id)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "quarantine item not found".into()))?;
    Ok(Json(QuarantineItemResponse {
        item,
        raw_base64,
        bayes_trained: None,
        bayes_scopes: Vec::new(),
    }))
}

async fn handle_quarantine_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<QuarantineItemResponse>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    let (item, raw_base64, first_release) = state
        .quarantine
        .release_once(&id)
        .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "quarantine item not found".into()))?;

    // Releasing held mail means "this was not spam": train Bayes ham for
    // the recipients, exactly once (repeat releases stay idempotent and
    // do not retrain).
    let mut bayes_trained = None;
    let mut bayes_scopes = Vec::new();
    if first_release {
        if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&raw_base64) {
            if let Ok(parsed) = ParsedMessage::parse(&raw) {
                let scopes = quarantine_bayes_scopes(&item);
                for scope in &scopes {
                    if state
                        .bayes
                        .learn_ham(&parsed, scope.as_deref())
                        .await
                        .is_ok()
                    {
                        state.stats.learn_ham_total.fetch_add(1, Ordering::Relaxed);
                    }
                }
                bayes_trained = Some("ham");
                bayes_scopes = scope_labels(&scopes);
            }
        }
    }
    Ok(Json(QuarantineItemResponse {
        item,
        raw_base64,
        bayes_trained,
        bayes_scopes,
    }))
}

#[derive(Serialize)]
struct QuarantineLearnSpamResponse {
    learned: &'static str,
    id: String,
    deleted: bool,
    bayes_scopes: Vec<String>,
}

/// Confirm a held message is spam: train Bayes spam (+ fuzzy hash) for
/// the recipients, then delete it from quarantine.
async fn handle_quarantine_learn_spam(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<QuarantineLearnSpamResponse>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    let (item, raw_base64) = state
        .quarantine
        .get(&id)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "quarantine item not found".into()))?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&raw_base64)
        .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    let parsed =
        ParsedMessage::parse(&raw).map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()))?;
    let scopes = quarantine_bayes_scopes(&item);
    for scope in &scopes {
        state
            .bayes
            .learn_spam(&parsed, scope.as_deref())
            .await
            .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
        state.stats.learn_spam_total.fetch_add(1, Ordering::Relaxed);
    }
    let fp = simhash_text(&parsed.combined_text());
    if fp != 0 {
        let _ = state
            .fuzzy
            .record(fp, "quarantine_spam", state.config.bayes.fuzzy_weight)
            .await;
    }
    let deleted = state.quarantine.delete(&id);
    Ok(Json(QuarantineLearnSpamResponse {
        learned: "spam",
        id,
        deleted,
        bayes_scopes: scope_labels(&scopes),
    }))
}

// ---- Per-user / per-domain spam settings API ----

async fn handle_settings_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SettingsConfig>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    Ok(Json(state.settings.snapshot()))
}

async fn handle_settings_get_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user): Path<String>,
) -> Result<Json<SpamSettings>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    state
        .settings
        .get_user(&user)
        .map(Json)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "no settings for user".into()))
}

async fn handle_settings_put_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user): Path<String>,
    Json(settings): Json<SpamSettings>,
) -> Result<Json<SpamSettings>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    settings
        .validate(&state.config.thresholds)
        .map_err(|err| (StatusCode::BAD_REQUEST, err))?;
    state
        .settings
        .put_user(&user, settings.clone())
        .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    Ok(Json(settings))
}

async fn handle_settings_delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    let deleted = state
        .settings
        .delete_user(&user)
        .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    if deleted {
        Ok(Json(serde_json::json!({"deleted": true, "user": user})))
    } else {
        Err((StatusCode::NOT_FOUND, "no settings for user".into()))
    }
}

async fn handle_settings_get_domain(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(domain): Path<String>,
) -> Result<Json<SpamSettings>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    state
        .settings
        .get_domain(&domain)
        .map(Json)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "no settings for domain".into()))
}

async fn handle_settings_put_domain(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(domain): Path<String>,
    Json(settings): Json<SpamSettings>,
) -> Result<Json<SpamSettings>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    settings
        .validate(&state.config.thresholds)
        .map_err(|err| (StatusCode::BAD_REQUEST, err))?;
    state
        .settings
        .put_domain(&domain, settings.clone())
        .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    Ok(Json(settings))
}

async fn handle_settings_delete_domain(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(domain): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    let deleted = state
        .settings
        .delete_domain(&domain)
        .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    if deleted {
        Ok(Json(serde_json::json!({"deleted": true, "domain": domain})))
    } else {
        Err((StatusCode::NOT_FOUND, "no settings for domain".into()))
    }
}

async fn handle_quarantine_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    check_api_token(&state, &headers)?;
    if state.quarantine.delete(&id) {
        Ok(Json(serde_json::json!({"deleted": true, "id": id})))
    } else {
        Err((StatusCode::NOT_FOUND, "quarantine item not found".into()))
    }
}

#[derive(Serialize)]
struct SymbolsResponse {
    thresholds: ThresholdsConfig,
    weights: HashMap<String, f64>,
}

async fn handle_symbols(State(state): State<AppState>) -> Json<SymbolsResponse> {
    Json(SymbolsResponse {
        thresholds: state.engine.thresholds().clone(),
        weights: state.engine.weight_overrides().clone(),
    })
}

/// JSON snapshot of runtime scan counters.
#[derive(Debug, Serialize)]
pub struct StatsResponse {
    pub scans_total: u64,
    pub accept_total: u64,
    pub add_header_total: u64,
    pub greylist_total: u64,
    pub soft_reject_total: u64,
    pub quarantine_total: u64,
    pub reject_total: u64,
    pub avg_scan_latency_ms: f64,
    pub scan_duration_micros_total: u64,
    pub bayes_spam_classifications: u64,
    pub bayes_ham_classifications: u64,
    pub clamav_scans_total: u64,
    pub clamav_errors_total: u64,
    pub learn_spam_total: u64,
    pub learn_ham_total: u64,
    pub fuzzy_adds_total: u64,
    pub milter_sessions_total: u64,
    pub symbol_hits: HashMap<String, u64>,
}

async fn handle_stats(State(state): State<AppState>) -> Json<StatsResponse> {
    Json(state.stats.snapshot())
}

async fn handle_metrics(State(state): State<AppState>) -> impl IntoResponse {
    use std::fmt::Write as _;

    let s = state.stats.snapshot();
    let duration_secs = s.scan_duration_micros_total as f64 / 1_000_000.0;
    let mut body = String::with_capacity(1024);
    let _ = writeln!(body, "# HELP mxshield_scans_total Total messages scanned.");
    let _ = writeln!(body, "# TYPE mxshield_scans_total counter");
    let _ = writeln!(body, "mxshield_scans_total {}", s.scans_total);
    let _ = writeln!(
        body,
        "# HELP mxshield_actions_total Messages by verdict action."
    );
    let _ = writeln!(body, "# TYPE mxshield_actions_total counter");
    let _ = writeln!(
        body,
        "mxshield_actions_total{{action=\"accept\"}} {}",
        s.accept_total
    );
    let _ = writeln!(
        body,
        "mxshield_actions_total{{action=\"add_header\"}} {}",
        s.add_header_total
    );
    let _ = writeln!(
        body,
        "mxshield_actions_total{{action=\"greylist\"}} {}",
        s.greylist_total
    );
    let _ = writeln!(
        body,
        "mxshield_actions_total{{action=\"soft_reject\"}} {}",
        s.soft_reject_total
    );
    let _ = writeln!(
        body,
        "mxshield_actions_total{{action=\"quarantine\"}} {}",
        s.quarantine_total
    );
    let _ = writeln!(
        body,
        "mxshield_actions_total{{action=\"reject\"}} {}",
        s.reject_total
    );
    let _ = writeln!(
        body,
        "# HELP mxshield_scan_latency_avg_ms Average scan latency in milliseconds."
    );
    let _ = writeln!(body, "# TYPE mxshield_scan_latency_avg_ms gauge");
    let _ = writeln!(
        body,
        "mxshield_scan_latency_avg_ms {:.4}",
        s.avg_scan_latency_ms
    );
    let _ = writeln!(
        body,
        "# HELP mxshield_scan_duration_seconds_sum Cumulative message scan duration in seconds."
    );
    let _ = writeln!(body, "# TYPE mxshield_scan_duration_seconds_sum counter");
    let _ = writeln!(
        body,
        "mxshield_scan_duration_seconds_sum {duration_secs:.6}"
    );
    let _ = writeln!(
        body,
        "# HELP mxshield_bayes_classifications_total Messages classified by Bayes."
    );
    let _ = writeln!(body, "# TYPE mxshield_bayes_classifications_total counter");
    let _ = writeln!(
        body,
        "mxshield_bayes_classifications_total{{class=\"spam\"}} {}",
        s.bayes_spam_classifications
    );
    let _ = writeln!(
        body,
        "mxshield_bayes_classifications_total{{class=\"ham\"}} {}",
        s.bayes_ham_classifications
    );
    let _ = writeln!(
        body,
        "# HELP mxshield_bayes_learns_total Messages trained in Bayes."
    );
    let _ = writeln!(body, "# TYPE mxshield_bayes_learns_total counter");
    let _ = writeln!(
        body,
        "mxshield_bayes_learns_total{{class=\"spam\"}} {}",
        s.learn_spam_total
    );
    let _ = writeln!(
        body,
        "mxshield_bayes_learns_total{{class=\"ham\"}} {}",
        s.learn_ham_total
    );
    let _ = writeln!(
        body,
        "# HELP mxshield_clamav_scans_total Total ClamAV scans attempted."
    );
    let _ = writeln!(body, "# TYPE mxshield_clamav_scans_total counter");
    let _ = writeln!(body, "mxshield_clamav_scans_total {}", s.clamav_scans_total);
    let _ = writeln!(
        body,
        "# HELP mxshield_clamav_errors_total Total ClamAV scan errors."
    );
    let _ = writeln!(body, "# TYPE mxshield_clamav_errors_total counter");
    let _ = writeln!(
        body,
        "mxshield_clamav_errors_total {}",
        s.clamav_errors_total
    );
    let _ = writeln!(
        body,
        "# HELP mxshield_fuzzy_adds_total Fuzzy hashes recorded."
    );
    let _ = writeln!(body, "# TYPE mxshield_fuzzy_adds_total counter");
    let _ = writeln!(body, "mxshield_fuzzy_adds_total {}", s.fuzzy_adds_total);
    let _ = writeln!(
        body,
        "# HELP mxshield_milter_sessions_total Total Milter TCP sessions accepted."
    );
    let _ = writeln!(body, "# TYPE mxshield_milter_sessions_total counter");
    let _ = writeln!(
        body,
        "mxshield_milter_sessions_total {}",
        s.milter_sessions_total
    );
    let _ = writeln!(
        body,
        "# HELP mxshield_symbol_hits_total Total hits per heuristic/engine symbol."
    );
    let _ = writeln!(body, "# TYPE mxshield_symbol_hits_total counter");
    let mut symbols_sorted: Vec<(&String, &u64)> = s.symbol_hits.iter().collect();
    symbols_sorted.sort_by(|a, b| a.0.cmp(b.0));
    for (sym, count) in symbols_sorted {
        let escaped = sym.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = writeln!(
            body,
            "mxshield_symbol_hits_total{{symbol=\"{escaped}\"}} {count}"
        );
    }
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use crate::auth::MockDnsResolver;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;
    use crate::server::milter::{MilterCommand, MilterPacket, MilterReply};

    fn test_state() -> AppState {
        let mut cfg = MxShieldConfig::default();
        cfg.auth.dnsbl_zones.clear();
        cfg.auth.surbl_zones.clear();
        cfg.bayes.min_learns = 1;
        cfg.guard.enabled = false;
        let dns = Arc::new(MockDnsResolver::default());
        build_app_state(cfg, Some(dns)).expect("state")
    }

    async fn http_raw_request(addr: std::net::SocketAddr, req: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream.write_all(req.as_bytes()).await.expect("write");
        stream.shutdown().await.expect("shutdown write");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("read");
        String::from_utf8_lossy(&resp).into_owned()
    }

    #[tokio::test]
    async fn live_http_e2e_checkv2_v1_scan_learn_fuzzy_stats_and_metrics() {
        let state = test_state();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let router = build_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        // 1. /healthz and /v1/health
        for path in ["/healthz", "/v1/health"] {
            let resp = http_raw_request(
                addr,
                &format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "{path} failed");
            assert!(resp.contains("\"status\":\"ok\""));
        }

        // 2. /v1/learn/spam & /v1/learn/ham
        let spam_msg = "From: win@bad.biz\r\nTo: u@me.org\r\nSubject: Free Crypto Jackpot\r\nDate: Fri, 18 Dec 2026 10:00:00 +0000\r\nMessage-ID: <s1@bad.biz>\r\n\r\nClaim your free bitcoin jackpot prize now!\r\n";
        let learn_spam_req = format!(
            "POST /v1/learn/spam HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{spam_msg}",
            spam_msg.len()
        );
        let resp = http_raw_request(addr, &learn_spam_req).await;
        assert!(resp.contains("\"learned\":\"spam\""));

        let ham_msg = "From: alice@corp.org\r\nTo: u@me.org\r\nSubject: Sprint Notes\r\nDate: Fri, 18 Dec 2026 10:00:00 +0000\r\nMessage-ID: <h1@corp.org>\r\n\r\nQuarterly architecture review meeting minutes.\r\n";
        let learn_ham_req = format!(
            "POST /v1/learn/ham HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ham_msg}",
            ham_msg.len()
        );
        let resp = http_raw_request(addr, &learn_ham_req).await;
        assert!(resp.contains("\"learned\":\"ham\""));

        // 3. Rspamd-compatible POST /checkv2
        let checkv2_req = format!(
            "POST /checkv2 HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{spam_msg}",
            spam_msg.len()
        );
        let resp = http_raw_request(addr, &checkv2_req).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("\"required_score\""));
        assert!(resp.contains("\"add_headers\""));
        assert!(resp.contains("X-MxShield-Score"));

        // 4. POST /v1/scan
        let scan_req = format!(
            "POST /v1/scan HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ham_msg}",
            ham_msg.len()
        );
        let resp = http_raw_request(addr, &scan_req).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("\"action\":\"accept\""));

        // 5. GET /metrics & /v1/stats & /v1/symbols
        let metrics = http_raw_request(
            addr,
            &format!("GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(metrics.contains("mxshield_scans_total 2"));
        assert!(metrics.contains("mxshield_scan_latency_avg_ms"));
        assert!(metrics.contains("mxshield_bayes_classifications_total{class=\"spam\"}"));
        assert!(metrics.contains("mxshield_bayes_learns_total{class=\"spam\"} 1"));
        assert!(metrics.contains("mxshield_clamav_scans_total 0"));
        assert!(metrics.contains("mxshield_clamav_errors_total 0"));
        assert!(metrics.contains("mxshield_symbol_hits_total{symbol="));

        let syms = http_raw_request(
            addr,
            &format!("GET /v1/symbols HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(syms.contains("\"thresholds\""));
    }

    #[tokio::test]
    async fn live_tcp_milter_session_clean_accept_and_spam_reject_with_addheader() {
        let mut cfg = MxShieldConfig::default();
        cfg.auth.dnsbl_zones.clear();
        cfg.auth.surbl_zones.clear();
        cfg.guard.enabled = true;
        cfg.guard.block_ips = vec!["198.51.100.66".into()];
        let state =
            build_app_state(cfg, Some(Arc::new(MockDnsResolver::default()))).expect("state");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = milter::serve_milter(listener, state, rx).await;
        });

        // Session 1: Clean message from allowlisted 127.0.0.1 -> ADDHEADER + ACCEPT
        {
            let mut sock = TcpStream::connect(addr).await.expect("connect");
            let mut opt_data = Vec::new();
            opt_data.extend_from_slice(&6u32.to_be_bytes());
            opt_data.extend_from_slice(&0x11u32.to_be_bytes());
            opt_data.extend_from_slice(&0u32.to_be_bytes());
            MilterPacket::new(MilterCommand::OptNeg as u8, opt_data)
                .write_to(&mut sock)
                .await
                .expect("optneg");
            let opt_resp = MilterPacket::read_from(&mut sock)
                .await
                .expect("read")
                .expect("pkt");
            assert_eq!(opt_resp.cmd, MilterReply::OptNeg as u8);

            // CONNECT 127.0.0.1
            let mut conn_data = b"localhost\x004".to_vec();
            conn_data.extend_from_slice(&2525u16.to_be_bytes());
            conn_data.extend_from_slice(b"127.0.0.1\0");
            MilterPacket::new(MilterCommand::Connect as u8, conn_data)
                .write_to(&mut sock)
                .await
                .expect("connect");
            assert_eq!(
                MilterPacket::read_from(&mut sock)
                    .await
                    .expect("r")
                    .expect("p")
                    .cmd,
                MilterReply::Continue as u8
            );

            MilterPacket::new(MilterCommand::Mail as u8, b"<alice@example.com>\0".to_vec())
                .write_to(&mut sock)
                .await
                .expect("mail");
            assert_eq!(
                MilterPacket::read_from(&mut sock)
                    .await
                    .expect("r")
                    .expect("p")
                    .cmd,
                MilterReply::Continue as u8
            );

            MilterPacket::new(
                MilterCommand::Header as u8,
                b"From\0Alice <alice@example.com>\0".to_vec(),
            )
            .write_to(&mut sock)
            .await
            .expect("hdr");
            assert_eq!(
                MilterPacket::read_from(&mut sock)
                    .await
                    .expect("r")
                    .expect("p")
                    .cmd,
                MilterReply::Continue as u8
            );

            MilterPacket::new(MilterCommand::Header as u8, b"Subject\0Hello\0".to_vec())
                .write_to(&mut sock)
                .await
                .expect("hdr2");
            let _ = MilterPacket::read_from(&mut sock).await.expect("r");

            MilterPacket::new(MilterCommand::Eoh as u8, Vec::new())
                .write_to(&mut sock)
                .await
                .expect("eoh");
            let _ = MilterPacket::read_from(&mut sock).await.expect("r");

            MilterPacket::new(
                MilterCommand::Body as u8,
                b"Hi there, clean message.\r\n".to_vec(),
            )
            .write_to(&mut sock)
            .await
            .expect("body");
            let _ = MilterPacket::read_from(&mut sock).await.expect("r");

            MilterPacket::new(MilterCommand::BodyEob as u8, Vec::new())
                .write_to(&mut sock)
                .await
                .expect("eob");

            let mut saw_add_header = false;
            let final_cmd = loop {
                let p = MilterPacket::read_from(&mut sock)
                    .await
                    .expect("r")
                    .expect("p");
                if p.cmd == MilterReply::AddHeader as u8 {
                    saw_add_header = true;
                } else {
                    break p.cmd;
                }
            };
            assert!(saw_add_header, "expected SMFIR_ADDHEADER packets");
            assert_eq!(final_cmd, MilterReply::Accept as u8);

            MilterPacket::new(MilterCommand::Quit as u8, Vec::new())
                .write_to(&mut sock)
                .await
                .expect("quit");
        }

        // Session 2: Blocklisted IP 198.51.100.66 -> SMFIR_REJECT
        {
            let mut sock = TcpStream::connect(addr).await.expect("connect");
            let mut conn_data = b"spammer.bad\x004".to_vec();
            conn_data.extend_from_slice(&4000u16.to_be_bytes());
            conn_data.extend_from_slice(b"198.51.100.66\0");
            MilterPacket::new(MilterCommand::Connect as u8, conn_data)
                .write_to(&mut sock)
                .await
                .expect("connect");
            let _ = MilterPacket::read_from(&mut sock).await.expect("r");

            MilterPacket::new(
                MilterCommand::Header as u8,
                b"From\0spam@bad.biz\0".to_vec(),
            )
            .write_to(&mut sock)
            .await
            .expect("hdr");
            let _ = MilterPacket::read_from(&mut sock).await.expect("r");

            MilterPacket::new(MilterCommand::BodyEob as u8, Vec::new())
                .write_to(&mut sock)
                .await
                .expect("eob");

            let final_cmd = loop {
                let p = MilterPacket::read_from(&mut sock)
                    .await
                    .expect("r")
                    .expect("p");
                if p.cmd != MilterReply::AddHeader as u8 {
                    break p.cmd;
                }
            };
            assert_eq!(final_cmd, MilterReply::Reject as u8);
            MilterPacket::new(MilterCommand::Quit as u8, Vec::new())
                .write_to(&mut sock)
                .await
                .expect("quit");
        }

        let _ = tx.send(true);
    }

    #[tokio::test]
    async fn live_milter_quarantine_chgheader_macros_pooling_and_unix_socket() {
        use crate::core::{ForceActionRule, HeaderChange};

        let mut cfg = MxShieldConfig::default();
        cfg.auth.dnsbl_zones.clear();
        cfg.auth.surbl_zones.clear();
        cfg.guard.enabled = true;
        cfg.guard.allow_ips.clear();
        cfg.guard.greylist_delay_secs = 0;
        cfg.force_actions.push(ForceActionRule {
            name: "quarantine_missing_from".into(),
            expression: "MISSING_FROM".into(),
            action: Action::Quarantine,
            priority: 10,
            message: Some("Quarantined: missing From header".into()),
            header_changes: vec![
                HeaderChange::Change {
                    index: 1,
                    name: "Subject".into(),
                    value: "[QUARANTINE] Rewritten".into(),
                },
                HeaderChange::Delete {
                    index: 1,
                    name: "X-Unwanted".into(),
                },
            ],
        });

        let dns = Arc::new(MockDnsResolver::default());
        let state = build_app_state(cfg, Some(dns)).expect("state");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = watch::channel(false);

        tokio::spawn(async move {
            let _ = milter::serve_milter(listener, state.clone(), rx).await;
        });

        // Pooled TCP connection sending:
        //  (1) Aborted transaction (SMFIC_ABORT)
        //  (2) Message 1 with SMFIC_MACRO {auth_authen} -> Quarantine + CHGHEADER + DELHEADER + ACCEPT
        //  (3) Message 2 on SAME connection (clean message) -> ACCEPT
        {
            let mut sock = TcpStream::connect(addr).await.expect("connect");

            // OPTNEG
            let mut opt_data = Vec::new();
            opt_data.extend_from_slice(&milter::MILTER_VERSION.to_be_bytes());
            opt_data.extend_from_slice(
                &(milter::SMFIF_ADDHDRS
                    | milter::SMFIF_CHGBODY
                    | milter::SMFIF_CHGHDRS
                    | milter::SMFIF_QUARANTINE)
                    .to_be_bytes(),
            );
            opt_data.extend_from_slice(&0u32.to_be_bytes());
            MilterPacket::new(MilterCommand::OptNeg as u8, opt_data)
                .write_to(&mut sock)
                .await
                .expect("optneg");
            let opt_reply = MilterPacket::read_from(&mut sock)
                .await
                .expect("read")
                .expect("pkt");
            assert_eq!(opt_reply.cmd, MilterReply::OptNeg as u8);
            let offered_actions = u32::from_be_bytes([
                opt_reply.data[4],
                opt_reply.data[5],
                opt_reply.data[6],
                opt_reply.data[7],
            ]);
            assert_ne!(offered_actions & milter::SMFIF_QUARANTINE, 0);
            assert_ne!(offered_actions & milter::SMFIF_CHGHDRS, 0);

            // Connect
            let mut conn_data = b"mx.client.test\x004".to_vec();
            conn_data.extend_from_slice(&2525u16.to_be_bytes());
            conn_data.extend_from_slice(b"203.0.113.5\0");
            MilterPacket::new(MilterCommand::Connect as u8, conn_data)
                .write_to(&mut sock)
                .await
                .expect("connect");
            let _ = MilterPacket::read_from(&mut sock).await.expect("r");

            // Aborted transaction
            MilterPacket::new(
                MilterCommand::Mail as u8,
                b"<aborted@example.com>\0".to_vec(),
            )
            .write_to(&mut sock)
            .await
            .expect("mail");
            let _ = MilterPacket::read_from(&mut sock).await.expect("r");
            MilterPacket::new(MilterCommand::Abort as u8, Vec::new())
                .write_to(&mut sock)
                .await
                .expect("abort");

            // Message 1: Macro + missing From -> Quarantine + CHGHEADER + DELHEADER + ACCEPT
            MilterPacket::new(
                MilterCommand::Macro as u8,
                b"M{auth_authen}\0alice@corp.example\0{i}\0Q12345\0".to_vec(),
            )
            .write_to(&mut sock)
            .await
            .expect("macro");
            MilterPacket::new(
                MilterCommand::Mail as u8,
                b"<alice@corp.example>\0".to_vec(),
            )
            .write_to(&mut sock)
            .await
            .expect("mail");
            let _ = MilterPacket::read_from(&mut sock).await.expect("r");
            MilterPacket::new(MilterCommand::Header as u8, b"Subject\0Original\0".to_vec())
                .write_to(&mut sock)
                .await
                .expect("hdr");
            let _ = MilterPacket::read_from(&mut sock).await.expect("r");
            MilterPacket::new(MilterCommand::BodyEob as u8, Vec::new())
                .write_to(&mut sock)
                .await
                .expect("eob");

            let mut saw_quarantine = false;
            let mut chg_count = 0usize;
            let final_cmd = loop {
                let p = MilterPacket::read_from(&mut sock)
                    .await
                    .expect("r")
                    .expect("p");
                if p.cmd == MilterReply::AddHeader as u8 {
                    continue;
                }
                if p.cmd == MilterReply::ChangeHeader as u8 {
                    chg_count += 1;
                } else if p.cmd == MilterReply::Quarantine as u8 {
                    saw_quarantine = true;
                    let reason = String::from_utf8_lossy(&p.data);
                    assert!(reason.contains("Quarantined: missing From header"));
                } else {
                    break p.cmd;
                }
            };
            assert!(saw_quarantine, "expected SMFIR_QUARANTINE");
            assert_eq!(chg_count, 2, "expected CHGHEADER + DELHEADER");
            assert_eq!(final_cmd, MilterReply::Accept as u8);

            // Message 2 on SAME pooled TCP connection (has From/Date/Message-ID -> Accept without quarantine)
            MilterPacket::new(MilterCommand::Mail as u8, b"<bob@corp.example>\0".to_vec())
                .write_to(&mut sock)
                .await
                .expect("mail2");
            let _ = MilterPacket::read_from(&mut sock).await.expect("r");
            for hdr in [
                b"From\0Bob <bob@corp.example>\0".as_slice(),
                b"Date\0Fri, 18 Dec 2026 12:00:00 +0000\0".as_slice(),
                b"Message-ID\0<pool2@corp.example>\0".as_slice(),
                b"Subject\0Pooled OK\0".as_slice(),
            ] {
                MilterPacket::new(MilterCommand::Header as u8, hdr.to_vec())
                    .write_to(&mut sock)
                    .await
                    .expect("hdr2");
                let _ = MilterPacket::read_from(&mut sock).await.expect("r");
            }
            MilterPacket::new(MilterCommand::BodyEob as u8, Vec::new())
                .write_to(&mut sock)
                .await
                .expect("eob2");

            let mut saw_q2 = false;
            let final_cmd2 = loop {
                let p = MilterPacket::read_from(&mut sock)
                    .await
                    .expect("r")
                    .expect("p");
                if p.cmd == MilterReply::AddHeader as u8 {
                    continue;
                }
                if p.cmd == MilterReply::Quarantine as u8 {
                    saw_q2 = true;
                } else {
                    break p.cmd;
                }
            };
            assert!(!saw_q2, "second pooled message should not be quarantined");
            assert_eq!(final_cmd2, MilterReply::Accept as u8);

            MilterPacket::new(MilterCommand::Quit as u8, Vec::new())
                .write_to(&mut sock)
                .await
                .expect("quit");
        }

        let _ = tx.send(true);

        // Live Unix domain socket Milter test
        #[cfg(unix)]
        {
            use tokio::net::{UnixListener, UnixStream};

            let sock_path =
                std::env::temp_dir().join(format!("mxshield_milter_{}.sock", std::process::id()));
            let _ = std::fs::remove_file(&sock_path);
            let ulistener = UnixListener::bind(&sock_path).expect("bind unix milter");
            let ustate = test_state();
            let (utx, urx) = watch::channel(false);
            tokio::spawn(async move {
                let _ = milter::serve_milter_unix(ulistener, ustate, urx).await;
            });

            let mut usock = UnixStream::connect(&sock_path).await.expect("connect unix");
            MilterPacket::new(MilterCommand::OptNeg as u8, vec![0; 12])
                .write_to(&mut usock)
                .await
                .expect("optneg unix");
            let reply = MilterPacket::read_from(&mut usock)
                .await
                .expect("r")
                .expect("p");
            assert_eq!(reply.cmd, MilterReply::OptNeg as u8);

            MilterPacket::new(MilterCommand::Quit as u8, Vec::new())
                .write_to(&mut usock)
                .await
                .expect("quit unix");
            let _ = utx.send(true);
            let _ = std::fs::remove_file(&sock_path);
        }
    }
}
