# mxshield

[![Crates.io](https://img.shields.io/crates/v/mxshield.svg)](https://crates.io/crates/mxshield)
[![Docs.rs](https://docs.rs/mxshield/badge.svg)](https://docs.rs/mxshield)
[![CI](https://github.com/foisalislambd/mxshield/actions/workflows/ci.yml/badge.svg)](https://github.com/foisalislambd/mxshield/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Current release: **0.2.2**. Apache-2.0 only.

**mxshield** is a high-speed, memory-safe Rust anti-spam, email authentication, and MIME/macro security engine built with `#![forbid(unsafe_code)]`. It evaluates incoming and outgoing mail over HTTP (`/checkv2` and `/v1/*`) or Milter TCP, combining SPF/DKIM/DMARC/ARC verification, DNSBLs, greylisting, per-user Bayesian filtering, ClamAV antivirus (on by default in the shipped compose stack), per-user/domain spam settings with custom rules, and deep OOXML/OLE2/PDF/phishing inspection.

**Replaces:** Rspamd (+ Olefy-style attachment scanning) in a Mailcow-style stack.

## Architecture

```text
  mxwire ──POST /v1/scan──▶ ┌────────────────── mxshield ──────────────────┐
  (or any MTA via Milter)   │ SPF/DKIM/DMARC/ARC/BIMI · DNSBL/SURBL        │
  mailox panel ──quarantine/│ greylist · rate limit · Bayes (per-user)     │
                learn API──▶│ MIME/macro/PDF/phishing inspection · ClamAV  │
                            │ verdict: accept/header/greylist/quarantine/  │
                            │          soft_reject/reject + score+symbols  │
                            └──────────────────────────────────────────────┘
```

## Role in the mailox suite

mxshield is the anti-spam and email-authentication engine of [mailox](https://github.com/foisalislambd/mailox), a self-hosted mail server suite made of five focused Rust engines. mailox is the control plane (admin panel, webmail, provisioning, TLS); mxshield decides whether a message is spam, forged, or dangerous. In a mailox deployment [mxwire](https://github.com/foisalislambd/mxwire) sends every inbound (and submitted) message to mxshield over HTTP before accepting it, and applies the returned verdict — accept, add a header, greylist, quarantine, or reject. Quarantined mail and Bayes training are managed from the mailox admin panel through mxshield's API.

It also runs standalone as a drop-in scanner for any MTA that can call an HTTP `/checkv2`-style endpoint or speak Milter.

## Features

- **Email authentication** — native SPF, DKIM, DMARC, and ARC verification with clean `Authentication-Results` headers.
- **Multi-layer spam scoring** — DNSBL/SURBL lookups (query-error codes never score), greylisting, fuzzy hashing, rate limiting, and per-user/global Bayesian learning. Spam learning also feeds the fuzzy store.
- **ClamAV antivirus** — on by default in the shipped `docker-compose.yml` (clamd service, fail-closed) and in `mxshield.example.toml`; virus hits reject. Needs ~1–1.5 GiB RAM for signatures.
- **Per-user/domain settings** — thresholds, allow/block sender lists, custom substring rules with optional forced actions, greylist/Bayes opt-outs, via TOML `[settings]` or the `/v1/settings` API, enforced in scan immediately.
- **Quarantine that learns** — releasing held mail trains Bayes ham for its recipients (once); `POST /v1/quarantine/{id}/learn-spam` trains spam and deletes the item.
- **Deep content inspection** — detects dangerous attachments, Office OOXML/OLE2 macros, suspicious PDF actions, and phishing URLs without needing heavy external runtimes.
- **Drop-in HTTP & Milter daemon** — exposes `/checkv2`, `/v1/scan`, `/v1/health`, and an optional Milter TCP listener.

## Quick Start

### 1. Install via Cargo

Available on [crates.io/crates/mxshield](https://crates.io/crates/mxshield):

```bash
cargo install mxshield
```

### 2. Run with Docker Compose (ClamAV on by default)

```bash
docker compose up -d   # mxshield + clamav, antivirus enabled, fail-closed
curl http://127.0.0.1:11333/v1/health   # clamav_enabled: true
```

The shipped [`docker-compose.yml`](docker-compose.yml) runs a `clamav`
service (signature DB on a volume, ~1-1.5 GiB RAM) and points mxshield at
it. Without Compose, the image loads `/etc/mxshield/mxshield.toml` (mount
your own over it) where ClamAV is also enabled against a local clamd at
`127.0.0.1:3310`; set `MXSHIELD_CLAMAV_ENABLED=false` if you run no clamd
at all. Bayes training, fuzzy hashes, settings and quarantine persist in
the `/var/lib/mxshield` volume. Keep the ports private (localhost /
internal network only).

Verify the daemon is healthy:

```bash
curl http://localhost:11333/v1/health
```

### 3. Build from Source

```bash
git clone https://github.com/foisalislambd/mxshield.git
cd mxshield
cargo build --release
./target/release/mxshield --help
```

## Configuration & usage

Copy the example config (or run with built-in defaults):

```bash
cp mxshield.example.toml mxshield.toml
```

### Common CLI Commands

```bash
# Start the HTTP (/checkv2, /v1/*) and Milter TCP daemon
mxshield --config mxshield.toml serve --bind 0.0.0.0:11333 --milter-bind 0.0.0.0:11332

# Scan a raw .eml message and print the spam verdict (add --json for machine output)
mxshield scan message.eml --ip 203.0.113.10 --from sender@example.org --rcpt alice@example.com --json

# Offline scan without live DNS queries
mxshield scan message.eml --offline

# Train the Bayesian classifier on spam or ham samples
mxshield learn spam spam-sample.eml --user alice@example.com
mxshield learn ham ham-sample.eml --user alice@example.com

# Run deep attachment, macro, PDF, and phishing URL inspection
mxshield inspect suspicious.eml --json
```


### HTTP API contract

`POST /v1/scan` and `POST /checkv2` accept **either**:

1. **Raw RFC 5322 bytes** (primary contract), with envelope data in headers
   (`IP`, `From`, `Rcpt`, `Helo`, `User` — or `X-MxShield-*` variants), or
2. a **JSON envelope**: `{"raw_base64": "<base64 RFC 5322>", "client_ip": "...",
   "mail_from": "...", "rcpt_to": ["..."], "helo_domain": "...",
   "auth_user": "..."}` (`raw_message_base64` / `raw_message` also accepted;
   this is what mxwire sends).

A JSON body without a raw-message field is rejected with `400` — it is never
scanned as if the JSON were mail. `/v1/scan` returns
`{score, action, reason, smtp_code, header_name, header_value, symbols[],
headers[], quarantine_id?}` where `action` is one of
`accept|add_header|greylist|soft_reject|quarantine|reject`. GTUBE test mail
and DMARC `p=reject` failures always `reject`; DMARC `p=quarantine` failures
`quarantine` (and are stored, see below).

| Endpoint | Purpose |
| :--- | :--- |
| `POST /v1/scan`, `POST /checkv2` | Scan (raw or JSON envelope); `/checkv2` is Rspamd-shaped |
| `POST /learnspam`, `POST /learnham` | Bayes training (Rspamd-compatible; raw or envelope) |
| `POST /v1/learn/spam`, `POST /v1/learn/ham` | Same, versioned aliases |
| `GET /v1/quarantine` | List held messages |
| `GET /v1/quarantine/{id}` | Held message + `raw_base64` |
| `POST /v1/quarantine/{id}/release` | Mark released, train Bayes ham for recipients (first release only), return `raw_base64` for caller reinjection |
| `POST /v1/quarantine/{id}/learn-spam` | Train Bayes spam (+ fuzzy hash) for recipients, delete held message |
| `DELETE /v1/quarantine/{id}` | Delete held message |
| `GET /v1/settings` | All per-user/domain spam settings |
| `GET/PUT/DELETE /v1/settings/users/{user}` | One mailbox's thresholds, allow/block lists, custom rules |
| `GET/PUT/DELETE /v1/settings/domains/{domain}` | Same, for a whole recipient domain |
| `POST /v1/fuzzy`, `POST /v1/reply/register` | Fuzzy hash add / reply-whitelist register |
| `GET /v1/health`, `GET /ping`, `GET /v1/stats`, `GET /v1/symbols`, `GET /metrics` | Health, stats, Prometheus metrics |

Set `server.api_token` (or `MXSHIELD_API_TOKEN`) to require
`Authorization: Bearer <token>` on learn/fuzzy/quarantine/settings endpoints.
There is no web UI; use the API/metrics or the mailox admin panel.

### Configuration file

One TOML file (see [`mxshield.example.toml`](mxshield.example.toml) for every option):

| Section | What it controls |
| :--- | :--- |
| `[server]` | HTTP `bind`, `milter_bind`, `hostname`, `max_message_bytes`, optional `api_token` |
| `[thresholds]` | Score cut-offs for `add_header`, `greylist`, `soft_reject`, `quarantine`, `reject` |
| `[bayes]` | Classifier on/off, `min_learns`, spam/ham weights, persistent `path` file or Valkey/Redis `redis_url` |
| `[auth]` | SPF/DKIM/DMARC/ARC/BIMI checks, `dnsbl_zones`, `surbl_zones` |
| `[inspect]` | Phishing-URL, PDF and RTF inspection, archive limits (`max_archive_entries`, `max_compression_ratio`) |
| `[clamav]` | clamd antivirus (enabled in the shipped config/compose): `enabled`, `address`, `timeout_ms`, `fail_closed` |
| `[settings]` | Per-user/domain spam settings + custom rules: `path`, `[settings.users."a@b"]`, `[settings.domains."b"]` (thresholds, allow/block, `custom_rules`, greylist/Bayes opt-outs) |
| `[guard]` | Greylisting delays, rate limits, allow/block IP and domain lists |
| `[quarantine]` | Held-message store: `enabled`, `dir`, `max_items` |
| `[weights]` | Per-symbol score overrides |

### Configuration & environment overrides

Config resolution: `--config <path>` → `$MXSHIELD_CONFIG` →
`/etc/mxshield/mxshield.toml` (if present) → built-in defaults.
Environment variables then override the file: `MXSHIELD_BIND`,
`MXSHIELD_MILTER_BIND`, `MXSHIELD_HOSTNAME`, `MXSHIELD_MAX_MESSAGE_BYTES`,
`MXSHIELD_API_TOKEN`, `MXSHIELD_BAYES_PATH` (persistent Bayes file),
`MXSHIELD_BAYES_REDIS_URL` (Valkey/Redis Bayes+fuzzy+guard),
`MXSHIELD_CLAMAV_ENABLED`, `MXSHIELD_CLAMAV_ADDRESS`,
`MXSHIELD_CLAMAV_FAIL_CLOSED`, `MXSHIELD_CLAMAV_TIMEOUT_MS`,
`MXSHIELD_FUZZY_PATH`, `MXSHIELD_SETTINGS_PATH`, `MXSHIELD_QUARANTINE_DIR`,
`MXSHIELD_QUARANTINE_ENABLED`, `MXSHIELD_REJECT_THRESHOLD`,
`MXSHIELD_GREYLIST_DELAY_SECS`. Without `bayes.path` or `redis_url`,
Bayes training is in-memory only and lost on restart.

### Ports & Endpoints

| Port / Path | Purpose |
| :--- | :--- |
| `11333` | HTTP scanning & admin API (`POST /checkv2`, `GET /v1/health`) |
| `11332` | Milter TCP listener for MTA integration |

## Integration with mailox

In the full [mailox](https://github.com/foisalislambd/mailox) stack you normally do not configure mxshield by hand — mailox generates its config and wires it to mxwire:

- **Scanning:** mxwire is configured with `[mxshield] base_url` pointing at mxshield and POSTs each raw message to `/v1/scan` with envelope headers; the verdict action drives accept / add-header / quarantine / tempfail / reject at SMTP time.
- **Admin:** the mailox panel uses the quarantine and learn endpoints (guarded by `MXSHIELD_API_TOKEN`) to release held mail and train the Bayes classifier from user actions.
- **Persistence:** Bayes training and quarantine live on a volume (or in Valkey/Redis for multi-node), so learning survives restarts.
- **Health:** mailox's watchdog polls `GET /v1/health`.

Keep both ports on a private network — mxshield trusts the envelope data its caller sends.

## Security

- `#![forbid(unsafe_code)]`; unprivileged user in Docker; no web UI attack surface.
- Keep ports 11333/11332 private: the scan contract trusts caller-supplied envelope data (client IP, sender), so only your MTA/panel may reach it.
- Guard learn/quarantine endpoints with `MXSHIELD_API_TOKEN`.
- Archive limits (`max_archive_entries`, `max_compression_ratio`) and macro/PDF inspection run on untrusted attachments inside the daemon — still keep the container updated.

## Documentation

Full guides live in [`docs/`](docs/README.md): [installation](docs/installation.md) · [configuration reference](docs/configuration-reference.md) · [protocols & API reference](docs/protocols-or-api-reference.md) · [integration with mailox](docs/integration-with-mailox.md) · [operations](docs/operations.md) · [troubleshooting](docs/troubleshooting.md) · [AI agent guide](docs/ai-agent-guide.md).

## Development

Requires Rust 1.88+ (see `rust-version` in `Cargo.toml`).

```bash
git clone https://github.com/foisalislambd/mxshield.git
cd mxshield
cargo build --release
cargo test --workspace --all-targets
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

`#![forbid(unsafe_code)]` is enforced. See [CONTRIBUTING.md](CONTRIBUTING.md).

## The mailox suite

Mailox is built as five focused, standalone Rust engines that work seamlessly together or independently:

| Engine | Crate | Role |
| :--- | :--- | :--- |
| **[mailox](https://github.com/foisalislambd/mailox)** | [`mailox`](https://crates.io/crates/mailox) | Control plane, Admin API & Web UI, Webmail, ACME TLS, Autodiscover, Watchdog, and Backup CLI |
| **[mxwire](https://github.com/foisalislambd/mxwire)** | [`mxwire`](https://crates.io/crates/mxwire) | Async SMTP / MTA server, submission, outbound queue, DKIM signing, and MTA-STS / DANE |
| **[mxshield](https://github.com/foisalislambd/mxshield)** | [`mxshield`](https://crates.io/crates/mxshield) | Anti-spam, SPF/DKIM/DMARC/ARC authentication, Bayes classifier, and MIME/macro security |
| **[dovecrate](https://github.com/foisalislambd/dovecrate)** | [`dovecrate`](https://crates.io/crates/dovecrate) | Mail store, IMAP4rev2/IMAPS, POP3/POP3S, LMTP, ManageSieve, JMAP, and Tantivy full-text search |
| **[davbay](https://github.com/foisalislambd/davbay)** | [`davbay`](https://crates.io/crates/davbay) | CalDAV, CardDAV, and WebDAV server for calendars, contacts, tasks, and iMIP scheduling |

## License

Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE) or
<https://www.apache.org/licenses/LICENSE-2.0>). Third-party dependencies
retain their own licenses and notices (see [NOTICE](NOTICE)).
