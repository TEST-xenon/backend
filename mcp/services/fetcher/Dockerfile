FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
WORKDIR /app
RUN pip install --no-cache-dir fastapi==0.169.1 uvicorn==0.58.0
COPY mcp_errors.py /app/mcp_errors.py
COPY services/fetcher/mcp_fetcher /app/mcp_fetcher
USER 10001:10001
