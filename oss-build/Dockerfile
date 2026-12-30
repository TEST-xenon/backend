# One image recipe for every Python service. Build with: docker build --build-arg SERVICE=gateway -t encrypp-gateway .
# The build context is backend/oss-build, so each service can install libs/common.
FROM python:3.12-slim AS base
ARG SERVICE
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN if [ "$SERVICE" = "oss-build" ]; then apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*; fi
WORKDIR /app
COPY libs/common /app/libs/common
COPY services/${SERVICE} /app/services/${SERVICE}
RUN pip install ./libs/common ./services/${SERVICE} && useradd --system --uid 10001 --no-create-home app \
    && mkdir /work && chown 10001 /work
USER 10001
