# mxshield configuration reference

Configuration file: mxshield.toml (`--config`, else `$MXSHIELD_CONFIG`, else `/etc/mxshield/mxshield.toml`, else built-in defaults; start from `mxshield.example.toml`).

| Key | Default (example) | Meaning |
| :--- | :--- | :--- |
| `[server] bind` / `milter_bind` | `0.0.0.0:11333` / `0.0.0.0:11332` | HTTP API and Milter listeners |
| `[server] hostname` | `mail.example.com` | Identity used in headers |
| `[server] max_message_bytes` | `26214400` (25 MiB) | Largest scanned message |
| `[server] api_token` | unset | Bearer token required on learn/fuzzy/quarantine/settings endpoints (prefer env `MXSHIELD_API_TOKEN`) |
| `[thresholds] add_header/greylist/soft_reject/quarantine/reject` | `4.0 / 6.0 / 10.0 / 13.0 / 15.0` | Score cut-offs per action |
| `[bayes] enabled/min_learns/spam_weight/ham_weight` | `true / 10 / 5.0 / -3.0` | Bayesian classifier tuning |
| `[bayes] path` | `/var/lib/mxshield/bayes.json` | Persistent training file (single node) |
| `[bayes] redis_url` / `key_prefix` | unset / `mxshield:bayes` | Valkey/Redis Bayes+fuzzy+guard (multi-node). Neither path nor redis = in-memory, lost on restart |
| `[auth] enabled/check_spf/check_dkim/check_dmarc/check_arc/check_bimi` | all `true` | Authentication checks |
| `[auth] dnsbl_zones` / `surbl_zones` | `zen.spamhaus.org`, `bl.spamcop.net` / `multi.surbl.org` | Blocklist zones |
| `[inspect] enabled/check_phishing_urls/check_pdf/check_rtf` | `true` | Deep content inspection |
| `[inspect] max_archive_entries` / `max_compression_ratio` | `500` / `100.0` | Archive-bomb limits |
| `[clamav] enabled/address/timeout_ms/fail_closed` | `true / 127.0.0.1:3310 / 5000 / false` in the shipped example config (compose sets address `clamav:3310`, fail-closed `true`) | clamd antivirus, on by default in shipped config/compose; built-in default without a config file is disabled |
| `[guard] enabled/greylist_delay_secs/greylist_expiry_secs` | `true / 300 / 86400` | Greylisting |
| `[guard] rate_limit_window_secs/rate_limit_max_requests` | `60 / 60` | Rate limiting |
| `[guard] allow_ips/allow_domains/block_ips/block_domains` | loopback allowed | Allow/block lists |
| `[quarantine] enabled/dir/max_items` | `true / /var/lib/mxshield/quarantine / 10000` | Held-message store |
| `[weights] SYMBOL = score` | unset | Per-symbol score overrides, e.g. `OLE2_VBA_MACRO = 9.0` |
| `[bayes] fuzzy_path` | `/var/lib/mxshield/fuzzy.json` | Persistent fuzzy hash store (spam learning feeds it) |
| `[settings] path` | `/var/lib/mxshield/settings.json` | Where the `/v1/settings` API persists per-user/domain settings |
| `[settings.users."a@b"]` / `[settings.domains."b"]` | unset | Per-user/domain thresholds override, `allow_senders`/`block_senders`/`allow_domains`/`block_domains`, `custom_rules` (`name/field/contains/score/action`), `greylist_enabled`, `bayes_enabled` |

Environment overrides (win over the file): `MXSHIELD_CONFIG`, `MXSHIELD_BIND`, `MXSHIELD_MILTER_BIND`, `MXSHIELD_HOSTNAME`, `MXSHIELD_MAX_MESSAGE_BYTES`, `MXSHIELD_API_TOKEN`, `MXSHIELD_BAYES_PATH`, `MXSHIELD_BAYES_REDIS_URL`, `MXSHIELD_CLAMAV_ENABLED`, `MXSHIELD_CLAMAV_ADDRESS`, `MXSHIELD_CLAMAV_FAIL_CLOSED`, `MXSHIELD_CLAMAV_TIMEOUT_MS`, `MXSHIELD_FUZZY_PATH`, `MXSHIELD_SETTINGS_PATH`, `MXSHIELD_QUARANTINE_DIR`, `MXSHIELD_QUARANTINE_ENABLED`, `MXSHIELD_REJECT_THRESHOLD`, `MXSHIELD_GREYLIST_DELAY_SECS`.

See also: [installation](installation.md) · [troubleshooting](troubleshooting.md)
