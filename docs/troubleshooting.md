# Troubleshooting mxshield

| Symptom | Likely cause / fix |
| :--- | :--- |
| Scan returns `400` | JSON envelope without a raw-message field (`raw_base64`/`raw_message_base64`/`raw_message`), or empty body |
| Everything greylisted on first contact | Normal greylisting (`greylist_delay_secs = 300`); allowlist trusted senders in `[guard] allow_ips/allow_domains` if unwanted |
| Bayes never affects scores | Fewer than `min_learns` training samples, or training lost on restart because neither `bayes.path` nor `redis_url` is set |
| Learn/quarantine endpoints return 401 | `MXSHIELD_API_TOKEN` set — send `Authorization: Bearer <token>` |
| Legit mail quarantined/rejected | Inspect `symbols[]` in the scan response; lower a symbol in `[weights]` or raise `[thresholds]`, then `learn ham` |
| ClamAV symbols on every scan | Shipped config enables ClamAV; clamd unreachable. Run the compose `clamav` service / a local clamd, fix the address, or set `MXSHIELD_CLAMAV_ENABLED=false`. `CLAMAV_FAIL_OPEN` = mail flowed unscanned; fail-closed gives soft-reject instead |
| DNSBL_QUERY_ERROR symbol | The DNSBL returned a 127.255.255.x query-error code (often Spamhaus blocking a public resolver). It scores 0; use a resolver the list allows |
| DNS checks slow/timeout | SPF/DKIM/DMARC/DNSBL need working DNS from the container; `mxshield scan --offline` isolates this |

Still stuck? Check the logs first, then the [configuration reference](configuration-reference.md) for the exact key names — a typo'd key is the most common cause of "my setting does nothing".
