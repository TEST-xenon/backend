# The signer: holds the primary signing key. Python only; no Go, no Node, no git.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS builder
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
    uv sync --frozen --no-dev --no-install-workspace --package encrypp-signer
COPY libs/common ./libs/common
COPY services/signer ./services/signer
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable --package encrypp-signer

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 --no-create-home app && mkdir -p /app && chown 10001 /app
WORKDIR /app
COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
USER 10001
