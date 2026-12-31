# The builder: Go toolchain + the programs the scanner's own release checks use. It holds NO secrets and no database access.
# Build with the backend folder as context:  docker build -f services/builder/Dockerfile -t encrypp-builder .
FROM golang:1.24-bookworm AS go
FROM node:24-bookworm-slim AS node

FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates openssh-client openssl curl zsh \
    && rm -rf /var/lib/apt/lists/*
COPY --from=go /usr/local/go /usr/local/go
# the same Node as the publisher, so the scanner's Worker test runs here too and the dry run matches the real release
COPY --from=node /usr/local/bin/node /usr/local/bin/node
WORKDIR /app
COPY libs/common /app/libs/common
COPY services/builder /app/services/builder
COPY edge /app/edge
ENV PUBLISH_EDGE_DIR=/app/edge
RUN pip install ./libs/common ./services/builder && useradd --system --uid 10001 --no-create-home app \
    && mkdir /state /work && chown 10001 /state /work
USER 10001
