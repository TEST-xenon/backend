FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS builder
COPY --from=ghcr.io/astral-sh/uv:0.11.17@sha256:03bdc89bb97986288441d1e57f631b2427541ac6cce5cf65da41745d3f76 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --extra fetcher

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY mcp_errors.py /app/mcp_errors.py
COPY services/fetcher/mcp_fetcher /app/mcp_fetcher
USER 10001:10001
