FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS authui
WORKDIR /ui
COPY auth-ui/package.json auth-ui/package-lock.json ./
RUN npm ci --ignore-scripts
COPY auth-ui/index.html auth-ui/src.js auth-ui/style.css auth-ui/vite.config.js ./
RUN npm run build

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS builder
COPY --from=ghcr.io/astral-sh/uv:0.11.17@sha256:03bdc89bb9798628846e60c3a9ad19006c8c3c724ccd2985a33145c039a0577b /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --extra api

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY mcp_errors.py /app/mcp_errors.py
COPY services/api/mcp_api /app/mcp_api
COPY --from=authui /ui/dist /app/auth_ui
COPY scripts/admin.py /app/admin.py
USER 10001:10001
