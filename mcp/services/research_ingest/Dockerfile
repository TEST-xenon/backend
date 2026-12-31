FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
WORKDIR /app
RUN pip install --no-cache-dir fastapi==0.169.1 uvicorn==0.58.0 'psycopg[binary]==3.3.11' pydantic==2.12.5
COPY services/research_ingest/mcp_research_ingest /app/mcp_research_ingest
USER 10001:10001
