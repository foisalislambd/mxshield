# mxshield protocols & API reference

## Ports

| Port | Protocol | Exposure |
| :--- | :--- | :--- |
| `11333` | HTTP scan/admin API (`/v1/scan`, `/checkv2`, `/v1/health`, …) | Private only |
| `11332` | Milter TCP | Private only |

## Scan contract

`POST /v1/scan` and `POST /checkv2` accept either:

1. **Raw RFC 5322 bytes** (primary contract) with envelope data in headers (`IP`, `From`, `Rcpt`, `Helo`, `User`, or `X-MxShield-*` variants), or
2. a **JSON envelope**: `{"raw_base64": "<base64 RFC 5322>", "client_ip": "...", "mail_from": "...", "rcpt_to": ["..."], "helo_domain": "...", "auth_user": "..."}` (`raw_message_base64` / `raw_message` also accepted; this is what mxwire sends).

A JSON body without a raw-message field is rejected with `400` — it is never scanned as if the JSON were mail. `/v1/scan` returns `{score, action, reason, smtp_code, header_name, header_value, symbols[], headers[], quarantine_id?}` where `action` is one of `accept|add_header|greylist|soft_reject|quarantine|reject`. GTUBE test mail and DMARC `p=reject` failures always `reject`; DMARC `p=quarantine` failures `quarantine` (and are stored).

| Endpoint | Purpose |
| :--- | :--- |
| `POST /v1/scan`, `POST /checkv2` | Scan (raw or JSON envelope); `/checkv2` is Rspamd-shaped |
| `POST /learnspam`, `POST /learnham` | Bayes training (Rspamd-compatible) |
| `POST /v1/learn/spam`, `POST /v1/learn/ham` | Same, versioned aliases |
| `GET /v1/quarantine` | List held messages |
| `GET /v1/quarantine/{id}` | Held message + `raw_base64` |
| `POST /v1/quarantine/{id}/release` | Mark released, train Bayes ham for recipients (first release only), return `raw_base64` |
| `POST /v1/quarantine/{id}/learn-spam` | Train Bayes spam (+ fuzzy), delete held message |
| `GET /v1/settings`, `GET/PUT/DELETE /v1/settings/users/{user}`, `GET/PUT/DELETE /v1/settings/domains/{domain}` | Per-user/domain spam settings + custom rules, enforced in scan |
| `DELETE /v1/quarantine/{id}` | Delete held message |
| `POST /v1/fuzzy`, `POST /v1/reply/register` | Fuzzy hash add / reply-whitelist register |
| `GET /v1/health`, `GET /ping`, `GET /v1/stats`, `GET /v1/symbols`, `GET /metrics` | Health, stats, Prometheus metrics |

Set `server.api_token` (or `MXSHIELD_API_TOKEN`) to require `Authorization: Bearer <token>` on learn/fuzzy/quarantine/settings endpoints. Scan responses include `settings_scope` when per-user/domain settings applied. There is no web UI; use the API/metrics or the mailox admin panel. A Milter TCP listener on port 11332 serves MTAs that speak Milter instead of HTTP.

## CLI

```bash
mxshield --config mxshield.toml serve --bind 0.0.0.0:11333 --milter-bind 0.0.0.0:11332
mxshield scan message.eml --ip 203.0.113.10 --from sender@example.org --rcpt alice@example.com --json
mxshield scan message.eml --offline          # no live DNS
mxshield learn spam|ham sample.eml --user alice@example.com
mxshield inspect suspicious.eml --json       # attachment/macro/PDF/URL inspection
```

See also: [configuration reference](configuration-reference.md) · [integration with mailox](integration-with-mailox.md)
