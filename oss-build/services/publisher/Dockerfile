# The publisher: Go + Node (Wrangler, pinned) + git/ssh. Holds the deploy token and the public-repository key, NOT the signing key.
# Build with the backend folder as context:  docker build -f services/publisher/Dockerfile -t encrypp-publisher .
FROM golang:1.24-bookworm AS go
FROM node:24-bookworm-slim AS node

FROM python:3.12-slim-bookworm
ARG WRANGLER_VERSION=4.177.0
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local \
    PUBLISH_WRANGLER_VERSION=${WRANGLER_VERSION}
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates openssh-client openssl curl zsh \
    && rm -rf /var/lib/apt/lists/*
COPY --from=go /usr/local/go /usr/local/go
# Node 24 (Wrangler 4.177 needs 22.19 or newer; the scanner's own Worker test needs 20+)
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && npm install -g wrangler@${WRANGLER_VERSION} && npm cache clean --force
WORKDIR /app
COPY libs/common /app/libs/common
COPY services/publisher /app/services/publisher
COPY edge /app/edge
ENV PUBLISH_EDGE_DIR=/app/edge
RUN pip install ./libs/common ./services/publisher && useradd --system --uid 10001 --no-create-home app \
    && mkdir /state /work && chown 10001 /state /work
USER 10001
