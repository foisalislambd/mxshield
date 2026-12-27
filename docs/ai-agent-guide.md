# mxshield — AI agent guide

Exact, copy-pasteable instructions for an AI agent (or a human in a hurry) deploying, configuring and verifying mxshield v0.2.2. mxshield is the Rust anti-spam, email-authentication and MIME/macro security engine of the [mailox](https://github.com/foisalislambd/mailox) suite; it replaces Rspamd (+ Olefy-style attachment scanning) in a Mailcow-style stack.

## Rules

- Prefer the Docker image `ghcr.io/foisalislambd/mxshield:latest`. Do not invent config keys — the full list is in [configuration-reference.md](configuration-reference.md).
- Never commit secrets (database URLs, tokens, passwords, private keys). Pass them via environment or a `0600` config file.
- Keep private ports private (see the port table in [protocols-or-api-reference.md](protocols-or-api-reference.md)).
- If the user runs the full mailox stack, do not hand-edit mxshield's config — mailox generates it; change settings in the mailox panel instead. See [integration-with-mailox.md](integration-with-mailox.md).

## Deploy (standalone, Docker)

```bash
docker pull ghcr.io/foisalislambd/mxshield:latest
docker run -d --name mxshield \
  -p 127.0.0.1:11333:11333 -p 127.0.0.1:11332:11332 \
  -v mxshield-data:/var/lib/mxshield \
  ghcr.io/foisalislambd/mxshield:latest
curl http://localhost:11333/v1/health
```

The image loads `/etc/mxshield/mxshield.toml` (mount your own over it) and persists Bayes training + quarantine under `/var/lib/mxshield`. ClamAV is enabled in the shipped config against a local clamd (`127.0.0.1:3310`); the shipped `docker-compose.yml` runs clamd for you (fail-closed, ~1-1.5 GiB RAM) — prefer `docker compose up -d`. With no clamd at all, add `-e MXSHIELD_CLAMAV_ENABLED=false`. Keep both ports private — mxshield trusts the envelope data its caller sends.

## Configure

Configuration file: mxshield.toml (`--config`, else `$MXSHIELD_CONFIG`, else `/etc/mxshield/mxshield.toml`, else built-in defaults; start from `mxshield.example.toml`). Every key, default and environment variable: [configuration-reference.md](configuration-reference.md).

## Verify

```bash
curl -fsS http://localhost:11333/v1/health
mxshield scan message.eml --offline --json
# GTUBE test string must always reject (see API reference)
curl -s http://localhost:11333/v1/stats
```

A healthy deployment passes every command above with exit code 0. If one fails, match the symptom in [troubleshooting.md](troubleshooting.md) before changing config.

## Operate

Health, metrics, logs and backup: [operations.md](operations.md).
