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

# Node.js + Playwright + Chromium are required by the browser-assisted phases
# (route discovery and DOM XSS detection); without them those phases degrade
# to a warning and are skipped. Installing them here (rather than a slim image
# + external sidecar) is the deliberate trade-off for an internal tool: a
# heavier worker image (~+700MB-1GB from Chromium) in exchange for DOM XSS
# working out of the box in the compose stack. Pin Playwright so the npm
# package and the Chromium build it downloads stay in lockstep.
ENV PLAYWRIGHT_VERSION=1.61.1
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl gnupg git perl libjson-perl libxml-writer-perl nmap \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
# Install Playwright into /app so `node /app/scripts/*.mjs` (cwd /app)
# resolves `import("playwright")`, and fetch Chromium plus its OS deps.
RUN npm install playwright@${PLAYWRIGHT_VERSION} \
    && npx playwright install --with-deps chromium \
    && npm cache clean --force

# Nikto has no Debian bookworm package (verified: `apt-get install nikto`
# fails with "Unable to locate package") -- it ships as pure Perl source, so
# clone it instead. `libjson-perl`/`libxml-writer-perl` above are its runtime
# module dependencies (verified against a real scan: nikto.pl exits with
# "Required module not found" without them).
RUN git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto \
    && rm -rf /opt/nikto/.git

COPY --from=builder /workspace/worker/target/release/rulescan-worker /usr/local/bin/rulescan-worker
COPY rules ./rules
COPY scripts ./scripts

ENV RULESCAN_RULES_PATH=/app/rules/baseline.json

CMD ["rulescan-worker"]
