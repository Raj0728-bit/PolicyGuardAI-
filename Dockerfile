# Multi-Stage Production Dockerfile optimized for Fly.io
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY backend/requirements.txt ./requirements.txt
RUN python -m pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir --prefer-binary -r requirements.txt


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    ENVIRONMENT=production \
    PORT=8000 \
    HOME=/app/data \
    XDG_CACHE_HOME=/app/data/.cache \
    DATABASE_URL=sqlite:////app/data/policyguard.db \
    CHROMA_STORE_PATH=/app/data/chroma_store

WORKDIR /app

# Runtime dependencies: Tesseract OCR, OpenMP (onnxruntime/chromadb), gosu privilege drop, curl healthcheck
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    libtesseract-dev \
    libgomp1 \
    ca-certificates \
    curl \
    gosu \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv
COPY backend/app ./app
COPY web-app ./web-app
COPY docker-entrypoint.sh ./docker-entrypoint.sh

RUN chmod +x /app/docker-entrypoint.sh && \
    useradd -m -u 10001 policyguard && \
    mkdir -p /app/data/chroma_store /app/data/.cache && \
    chown -R policyguard:policyguard /app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${PORT:-8000}/api/v1/health" || exit 1

ENTRYPOINT ["/app/docker-entrypoint.sh"]
