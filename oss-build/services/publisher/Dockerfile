# The publisher: Go + Node (Wrangler, pinned) + git/ssh. Holds the deploy token and the public-repository key, NOT the signing key.
# Build with backend/oss-build as context: docker build -f services/publisher/Dockerfile -t encrypp-publisher .
FROM golang:1.24-bookworm@sha256:1a6d4452c65dea36aac2e2d606b01b4a029ec90cc1ae53890540ce6173ea77ac AS go
FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS node

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS pybuilder
COPY --from=ghcr.io/astral-sh/uv:0.11.17@sha256:03bdc89bb9798628846e60c3a9ad19006c8c3c724ccd2985a33145c039a0577b /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY libs/common/pyproject.toml ./libs/common/pyproject.toml
COPY services/builder/pyproject.toml ./services/builder/pyproject.toml
COPY services/gateway/pyproject.toml ./services/gateway/pyproject.toml
COPY services/notifier/pyproject.toml ./services/notifier/pyproject.toml
COPY services/oss-build/pyproject.toml ./services/oss-build/pyproject.toml
COPY services/publisher/pyproject.toml ./services/publisher/pyproject.toml
COPY services/signer/pyproject.toml ./services/signer/pyproject.toml
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-workspace --package encrypp-publisher
COPY libs/common ./libs/common
COPY services/publisher ./services/publisher
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable --package encrypp-publisher

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
ARG WRANGLER_VERSION=4.177.0
ENV PATH="/app/.venv/bin:/usr/local/go/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 GOTOOLCHAIN=local \
    PUBLISH_WRANGLER_VERSION=${WRANGLER_VERSION} PUBLISH_EDGE_DIR=/app/edge
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates openssh-client openssl curl zsh \
    && rm -rf /var/lib/apt/lists/*
COPY --from=go /usr/local/go /usr/local/go
# Node 24 (Wrangler 4.177 needs 22.19 or newer; the scanner's own Worker test needs 20+)
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && npm install -g wrangler@${WRANGLER_VERSION} && npm cache clean --force \
    && useradd --system --uid 10001 --no-create-home app \
    && mkdir -p /app /state /work && chown 10001 /app /state /work
WORKDIR /app
COPY --from=pybuilder --chown=10001:10001 /app/.venv /app/.venv
COPY --chown=10001:10001 edge /app/edge
USER 10001
