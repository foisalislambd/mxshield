# syntax=docker/dockerfile:1

FROM rust:1-slim-bookworm AS builder
WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock* ./
COPY src ./src

RUN cargo build --release --bin mxshield

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system mxshield \
    && useradd --system --gid mxshield --home-dir /var/lib/mxshield --create-home --shell /usr/sbin/nologin mxshield

COPY --from=builder /build/target/release/mxshield /usr/local/bin/mxshield
COPY mxshield.example.toml /etc/mxshield/mxshield.toml

RUN chown -R mxshield:mxshield /etc/mxshield /var/lib/mxshield

USER mxshield
WORKDIR /var/lib/mxshield

# Config is actually loaded: --config below, $MXSHIELD_CONFIG, or the
# /etc/mxshield/mxshield.toml fallback in the binary. Mount your own file
# over /etc/mxshield/mxshield.toml or override via MXSHIELD_* env vars
# (the shipped config has ClamAV enabled; docker-compose.yml points it
# at its clamav service via MXSHIELD_CLAMAV_ADDRESS=clamav:3310 and
# MXSHIELD_CLAMAV_FAIL_CLOSED=true; set MXSHIELD_CLAMAV_ENABLED=false
# when running without any clamd,
# MXSHIELD_BAYES_REDIS_URL=redis://valkey:6379/0 MXSHIELD_API_TOKEN=...).
# Bayes training + quarantine persist under /var/lib/mxshield (volume).
ENV MXSHIELD_CONFIG=/etc/mxshield/mxshield.toml \
    MXSHIELD_BAYES_PATH=/var/lib/mxshield/bayes.json \
    MXSHIELD_FUZZY_PATH=/var/lib/mxshield/fuzzy.json \
    MXSHIELD_SETTINGS_PATH=/var/lib/mxshield/settings.json \
    MXSHIELD_QUARANTINE_DIR=/var/lib/mxshield/quarantine
VOLUME ["/var/lib/mxshield"]

EXPOSE 11333 11332

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:11333/v1/health || exit 1

ENTRYPOINT ["/usr/local/bin/mxshield"]
CMD ["--config", "/etc/mxshield/mxshield.toml", "serve", "--bind", "0.0.0.0:11333", "--milter-bind", "0.0.0.0:11332"]
