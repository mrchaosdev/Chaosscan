FROM rust:1-bookworm AS builder

WORKDIR /workspace
COPY backend/Cargo.toml ./backend/Cargo.toml
COPY backend/Cargo.lock ./backend/Cargo.lock
COPY backend/src ./backend/src
COPY backend/migrations ./backend/migrations
COPY rules ./rules

WORKDIR /workspace/backend
RUN cargo build --release

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates wget \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /workspace/backend/target/release/rulescan-backend /usr/local/bin/rulescan-backend
COPY rules ./rules
COPY scripts ./scripts

ENV RULESCAN_BIND_ADDR=0.0.0.0:5177
EXPOSE 5177

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD wget -qO- http://127.0.0.1:5177/health > /dev/null || exit 1

CMD ["rulescan-backend"]
