# Installing mxshield

mxshield replaces Rspamd (+ Olefy-style attachment scanning) in a Mailcow-style stack in the [mailox](https://github.com/foisalislambd/mailox) suite, and also runs standalone. If you want the full mail server, install mailox itself — it deploys and configures mxshield for you. This page is for running mxshield on its own.

## Docker (recommended)

```bash
docker pull ghcr.io/foisalislambd/mxshield:latest
docker run -d --name mxshield \
  -p 127.0.0.1:11333:11333 -p 127.0.0.1:11332:11332 \
  -v mxshield-data:/var/lib/mxshield \
  ghcr.io/foisalislambd/mxshield:latest
curl http://localhost:11333/v1/health
```

The image loads `/etc/mxshield/mxshield.toml` (mount your own over it) and persists Bayes training + quarantine under `/var/lib/mxshield`. ClamAV is enabled in the shipped config against a local clamd (`127.0.0.1:3310`); the shipped `docker-compose.yml` runs clamd for you (fail-closed, ~1-1.5 GiB RAM) — prefer `docker compose up -d`. With no clamd at all, add `-e MXSHIELD_CLAMAV_ENABLED=false`. Keep both ports private — mxshield trusts the envelope data its caller sends.

## Cargo

Available on [crates.io/crates/mxshield](https://crates.io/crates/mxshield) (Rust 1.88+):

```bash
cargo install mxshield
mxshield --help
```

## Build from source

```bash
git clone https://github.com/foisalislambd/mxshield.git
cd mxshield
cargo build --release --locked
./target/release/mxshield --help
```

## Next steps

- Configure it: [configuration reference](configuration-reference.md)
- Check ports and contracts: [protocols & API reference](protocols-or-api-reference.md)
- Running inside mailox instead: [integration with mailox](integration-with-mailox.md)
