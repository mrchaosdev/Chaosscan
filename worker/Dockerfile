FROM rust:1-bookworm AS builder

WORKDIR /workspace
COPY backend/Cargo.toml ./backend/Cargo.toml
COPY backend/Cargo.lock ./backend/Cargo.lock
COPY backend/src ./backend/src
COPY backend/migrations ./backend/migrations
COPY worker/Cargo.toml ./worker/Cargo.toml
COPY worker/Cargo.lock ./worker/Cargo.lock
COPY worker/src ./worker/src
COPY rules ./rules

WORKDIR /workspace/worker
RUN cargo build --release

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /workspace/worker/target/release/rulescan-worker /usr/local/bin/rulescan-worker
COPY rules ./rules
COPY scripts ./scripts

ENV RULESCAN_RULES_PATH=/app/rules/baseline.json

CMD ["rulescan-worker"]
