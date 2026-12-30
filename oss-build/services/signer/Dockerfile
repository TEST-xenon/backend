# The signer: holds the primary signing key. Python only; no Go, no Node, no git.
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY libs/common /app/libs/common
COPY services/signer /app/services/signer
RUN pip install ./libs/common ./services/signer && useradd --system --uid 10001 --no-create-home app
USER 10001
