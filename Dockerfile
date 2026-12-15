# syntax=docker/dockerfile:1.7

ARG GO_IMAGE=golang:1.25-bookworm

# Stage 1: Build static leaflow-agent-shim binary (zero external runtime dependencies)
FROM ${GO_IMAGE} AS shim-builder
ENV CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN go build -trimpath -ldflags="-s -w" -o /out/leaflow-agent-shim ./cmd/leaflow-agent-shim

# Stage 2: Extract ONLY the single native glibc opencode binary (avoids shipping 3 unused ~262MB copies)
FROM node:22-bookworm-slim AS opencode-extractor
ARG OPENCODE_VERSION=2.5.1
RUN npm install -g "@opencode/cli@${OPENCODE_VERSION}" \
    && mkdir -p /out \
    && cp -L /usr/local/bin/opencode /out/opencode \
    && chmod 0755 /out/opencode \
    && /out/opencode --version

# Stage 3: Managed Agent Runtime Image (Unmodified OpenCode v2 + leaflow-agent-shim + developer & MCP toolchain)
FROM node:22-bookworm-slim AS runtime

LABEL org.opencontainers.image.source="https://github.com/LeaflowNET/run-agent" \
      org.opencontainers.image.description="Open-source runtime image and A2A v1.0 / Auto-Review shim for Leaflow Run Managed Agents" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/data \
    XDG_CONFIG_HOME=/data/.config \
    XDG_DATA_HOME=/data/.local/share \
    XDG_CACHE_HOME=/data/.cache \
    XDG_STATE_HOME=/data/.local/state \
    NPM_CONFIG_CACHE=/data/.cache/npm \
    UV_CACHE_DIR=/data/.cache/uv \
    UV_TOOL_DIR=/data/.local/share/uv/tools \
    PIP_CACHE_DIR=/data/.cache/pip \
    OPENCODE_DISABLE_AUTOUPDATE=1 \
    OPENCODE_DISABLE_MODELS_FETCH=1 \
    OPENCODE_DISABLE_FREE_MODELS=1 \
    OPENCODE_DISABLE_CLAUDE_CODE_PROMPT=1 \
    OPENCODE_DISABLE_PROJECT_CONFIG=1 \
    PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH=/usr/bin/chromium \
    PLAYWRIGHT_MCP_EXECUTABLE_PATH=/usr/bin/chromium \
    PLAYWRIGHT_MCP_HEADLESS=true \
    PLAYWRIGHT_MCP_SANDBOX=false \
    CHROME_PATH=/usr/bin/chromium \
    PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
    LEAFLOW_AGENT_LISTEN_ADDR=:8080 \
    LEAFLOW_AGENT_SHIM_CONFIG=/etc/leaflow-agent/shim.json \
    LEAFLOW_OPENCODE_URL=http://127.0.0.1:4096

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      chromium \
      curl \
      fonts-liberation \
      git \
      jq \
      openssh-client \
      python3 \
      python3-pip \
      python3-venv \
      ripgrep \
      fd-find \
      bash \
      procps \
      tini \
      util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/fdfind /usr/local/bin/fd \
    && (id -u agent >/dev/null 2>&1 || useradd -m -u 10001 -s /bin/bash -d /data agent) \
    && (id -u shim >/dev/null 2>&1 || useradd -M -u 10002 -g 10001 -s /usr/sbin/nologin shim)

COPY --from=opencode-extractor /out/opencode /usr/local/bin/opencode
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/
COPY --from=shim-builder /out/leaflow-agent-shim /usr/local/bin/leaflow-agent-shim
COPY entrypoint.sh /usr/local/bin/leaflow-agent-entrypoint.sh
RUN chmod 0755 /usr/local/bin/opencode /usr/local/bin/leaflow-agent-shim /usr/local/bin/leaflow-agent-entrypoint.sh

# Keep user-installed npm/uv/pip CLIs, OpenCode plugins, and any custom Playwright browsers inside /data (persisted on Cloud Disk)
ENV NPM_CONFIG_PREFIX=/data/.local \
    PLAYWRIGHT_BROWSERS_PATH=/data/.cache/ms-playwright \
    PATH=/data/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN mkdir -p /data/workspace /data/sessions /data/.local/bin /data/.config/opencode/plugins /data/.cache/npm /data/.cache/uv /data/.cache/ms-playwright /data/.npm /data/.leaflow /etc/leaflow-agent /etc/opencode \
    && chown -R 10001:10001 /data \
    && chown 10002:10001 /data/.leaflow \
    && chown 10002:0 /etc/opencode \
    && chmod 0755 /etc/opencode \
    && chmod 0750 /data/.leaflow \
    && chmod 0775 /data/sessions

WORKDIR /data/workspace
EXPOSE 8080

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/leaflow-agent-entrypoint.sh"]
