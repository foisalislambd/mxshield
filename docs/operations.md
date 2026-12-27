# Operating mxshield

- **Health:** `curl http://localhost:11333/v1/health` (Docker healthcheck uses the same endpoint).
- **Metrics/stats:** `GET /metrics` (Prometheus), `GET /v1/stats`, `GET /v1/symbols`. Keep private.
- **Logs:** stdout/stderr.
- **State to back up:** Bayes training (`bayes.path` file or Redis), fuzzy hashes (`bayes.fuzzy_path`), settings (`settings.path`) and the quarantine directory. Without `bayes.path`/`redis_url`, training is in-memory and lost on restart.
- **Training:** `mxshield learn spam|ham <file> --user <addr>` or the learn API; per-user classifiers need `min_learns` samples before they score. Quarantine release trains ham, `learn-spam` on a held item trains spam. Spam learning also records a fuzzy hash.
- **Antivirus:** `GET /v1/health` reports `clamav_enabled`; `CLAMAV_VIRUS` rejects, `CLAMAV_SCAN_FAILED` (fail-closed) soft-rejects, `CLAMAV_FAIL_OPEN` means clamd was unreachable and mail flowed unscanned.
- **Tuning:** adjust `[thresholds]` and `[weights]`; watch `symbols[]` in scan responses to see why a message scored as it did.

See also: [troubleshooting](troubleshooting.md) · [configuration reference](configuration-reference.md)
