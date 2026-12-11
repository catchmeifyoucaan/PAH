FROM docker:27-cli AS docker-cli

FROM node:24.15.0-bookworm-slim AS node_runtime

# Recon runs inside the long-lived engine process, so its pinned discovery
# binaries must be present in the engine image as well as the disposable runner.
FROM golang:1.27.5-bookworm AS web_recon_tools
ENV GOBIN=/out
RUN mkdir -p /out \
    && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.7 \
    && go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.2.2 \
    && go install github.com/projectdiscovery/httpx/cmd/httpx@v1.7.0 \
    && go install github.com/projectdiscovery/katana/cmd/katana@v1.1.1 \
    && go install github.com/lc/gau/v2/cmd/gau@v2.2.4

FROM python:3.15.2-slim-bookworm

WORKDIR /app

# Copy the Node runtime as a tree so the npm/npx symlinks retain their targets.
COPY --from=node_runtime /usr/local/ /usr/local/
COPY --from=web_recon_tools /out/ /usr/local/bin/

RUN apt-get update \
    && apt-get install -y --no-install-recommends bash ca-certificates chromium curl git util-linux \
    && npm install --global --no-audit --no-fund npm@12.0.1 \
    && npm install --global --no-audit --no-fund @openai/codex@0.171.0 \
    && npm install --global --no-audit --no-fund --allow-scripts=@anthropic-ai/claude-code @anthropic-ai/claude-code@2.1.215 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Keep sensitive bind mounts below one root-only traversal boundary. The legacy
# paths remain root-visible symlinks for runtime config and existing installs.
RUN mkdir -p /run/open-kritt-secrets \
    && chmod 0700 /run/open-kritt-secrets \
    && ln -s /run/open-kritt-secrets/credentials /credentials \
    && ln -s /run/open-kritt-secrets/codex-accounts /codex-accounts \
    && ln -s /run/open-kritt-secrets/codex-home-source /codex-home-source \
    && ln -s /run/open-kritt-secrets/local-repos /local_repos

# Tool-enabled scans run as root inside disposable per-job containers. Keep
# Cursor in a shared, checksummed image path so every runner can invoke it.
ARG TARGETARCH
ARG CURSOR_AGENT_VERSION=2026.07.09-a3815c0
RUN case "${TARGETARCH}" in \
      amd64) cursor_arch=x64; cursor_sha256=c7c1f32249cedb99cc20cd4eed1f9308dc2299a78c283bbc6efd6d658cd4977e ;; \
      arm64) cursor_arch=arm64; cursor_sha256=11b2b6801136a11a3632a4b1080ea3bfc7d97d0a68382be9ede1faf5333207fb ;; \
      *) echo "unsupported Cursor Agent architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://downloads.cursor.com/lab/${CURSOR_AGENT_VERSION}/linux/${cursor_arch}/agent-cli-package.tar.gz" -o /tmp/cursor-agent.tar.gz \
    && echo "${cursor_sha256}  /tmp/cursor-agent.tar.gz" | sha256sum -c - \
    && mkdir -p "/opt/cursor-agent/versions/${CURSOR_AGENT_VERSION}" \
    && tar --strip-components=1 -xzf /tmp/cursor-agent.tar.gz -C "/opt/cursor-agent/versions/${CURSOR_AGENT_VERSION}" \
    && ln -s "/opt/cursor-agent/versions/${CURSOR_AGENT_VERSION}/cursor-agent" /usr/local/bin/agent \
    && ln -s "/opt/cursor-agent/versions/${CURSOR_AGENT_VERSION}/cursor-agent" /usr/local/bin/cursor-agent \
    && rm /tmp/cursor-agent.tar.gz

COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
COPY bin/kritt-request /usr/local/bin/kritt-request
RUN chmod 0755 /usr/local/bin/kritt-request

ENV ENGINE_DATA_DIR=/data \
    ENGINE_CHECKOUT_CACHE_DIR=/checkout-cache \
    ENGINE_WORKER_COUNT=25 \
    CODEX_HOME=/root/.codex \
    PATH="/root/.local/bin:${PATH}"

CMD ["python", "-m", "open_kritt_engine"]
