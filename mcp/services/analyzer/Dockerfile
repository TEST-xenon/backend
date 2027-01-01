FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS builder
COPY --from=ghcr.io/astral-sh/uv:0.11.17@sha256:03bdc89bb9798628846e60c3a9ad19006c8c3c724ccd2985a33145c039a0577b /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --extra analyzer

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY mcp_errors.py /app/mcp_errors.py
COPY services/analyzer/mcp_analyzer /app/mcp_analyzer
COPY services/analyzer/bin/scanner /app/scanner
COPY scanner.lock /app/scanner.lock
RUN python -c "import hashlib,json,pathlib; p=pathlib.Path('/app/scanner'); lock=json.loads(pathlib.Path('/app/scanner.lock').read_text()); assert lock['architecture']=='linux/amd64' and hashlib.sha256(p.read_bytes()).hexdigest()==lock['sha256']" && chmod 0555 /app/scanner
USER 10001:10001
