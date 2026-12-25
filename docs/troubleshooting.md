# Troubleshooting mxshield

| Symptom | Likely cause / fix |
| :--- | :--- |
| Scan returns `400` | JSON envelope without a raw-message field (`raw_base64`/`raw_message_base64`/`raw_message`), or empty body |
| Everything greylisted on first contact | Normal greylisting (`greylist_delay_secs = 300`); allowlist trusted senders in `[guard] allow_ips/allow_domains` if unwanted |
| Bayes never affects scores | Fewer than `min_learns` training samples, or training lost on restart because neither `bayes.path` nor `redis_url` is set |
| Learn/quarantine endpoints return 401 | `MXSHIELD_API_TOKEN` set — send `Authorization: Bearer <token>` |
| Legit mail quarantined/rejected | Inspect `symbols[]` in the scan response; lower a symbol in `[weights]` or raise `[thresholds]`, then `learn ham` |
| ClamAV symbols on every scan | `[clamav] enabled = true` but clamd unreachable; fix address or set `fail_closed = false` / disable |
| DNS checks slow/timeout | SPF/DKIM/DMARC/DNSBL need working DNS from the container; `mxshield scan --offline` isolates this |

Still stuck? Check the logs first, then the [configuration reference](configuration-reference.md) for the exact key names — a typo'd key is the most common cause of "my setting does nothing".
