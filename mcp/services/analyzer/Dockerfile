FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
WORKDIR /app
RUN pip install --no-cache-dir fastapi==0.169.1 uvicorn==0.58.0
COPY mcp_errors.py /app/mcp_errors.py
COPY services/analyzer/mcp_analyzer /app/mcp_analyzer
COPY services/analyzer/bin/scanner /app/scanner
COPY scanner.lock /app/scanner.lock
RUN python -c "import hashlib,json,pathlib; p=pathlib.Path('/app/scanner'); lock=json.loads(pathlib.Path('/app/scanner.lock').read_text()); assert lock['architecture']=='linux/amd64' and hashlib.sha256(p.read_bytes()).hexdigest()==lock['sha256']" && chmod 0555 /app/scanner
USER 10001:10001
