FROM node:24-alpine AS authui
WORKDIR /ui
COPY auth-ui/package.json auth-ui/package-lock.json ./
RUN npm ci --ignore-scripts
COPY auth-ui/index.html auth-ui/src.js auth-ui/style.css auth-ui/vite.config.js ./
RUN npm run build

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
WORKDIR /app
RUN pip install --no-cache-dir mcp==2.4.1 fastapi==0.169.1 uvicorn==0.58.0 'psycopg[binary]==3.3.11' httpx==0.29.0 PyJWT==2.15.1 cryptography==51.0.1
COPY mcp_errors.py /app/mcp_errors.py
COPY services/api/mcp_api /app/mcp_api
COPY --from=authui /ui/dist /app/auth_ui
COPY scripts/admin.py /app/admin.py
USER 10001:10001
