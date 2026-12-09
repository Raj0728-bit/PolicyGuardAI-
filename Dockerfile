# Self-Contained Multi-Stage Production Dockerfile for Fly.io
# Automatically resolves requirements.txt and app code whether built from:
#   1) Repository root (backend/requirements.txt, backend/app, web-app)
#   2) Nested workspace root (policyguard-ai/backend/requirements.txt)
#   3) Backend directory (requirements.txt, app)

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY . /src

RUN python -m venv /opt/venv && \
    /opt/venv/bin/python -m pip install --no-cache-dir --upgrade pip && \
    if [ -f /src/backend/requirements.txt ]; then \
        REQ_FILE=/src/backend/requirements.txt; \
    elif [ -f /src/policyguard-ai/backend/requirements.txt ]; then \
        REQ_FILE=/src/policyguard-ai/backend/requirements.txt; \
    elif [ -f /src/requirements.txt ]; then \
        REQ_FILE=/src/requirements.txt; \
    else \
        echo "ERROR: requirements.txt not found in build context:" && find /src -maxdepth 3 && exit 1; \
    fi && \
    echo "Installing dependencies from $REQ_FILE" && \
    /opt/venv/bin/pip install --no-cache-dir --prefer-binary -r "$REQ_FILE"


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

# Runtime OS libraries: Tesseract OCR, OpenMP (onnxruntime/chromadb), gosu, curl
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    libtesseract-dev \
    libgomp1 \
    ca-certificates \
    curl \
    gosu \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /src /tmp/src

RUN if [ -d /tmp/src/backend/app ]; then \
        cp -r /tmp/src/backend/app /app/app; \
    elif [ -d /tmp/src/policyguard-ai/backend/app ]; then \
        cp -r /tmp/src/policyguard-ai/backend/app /app/app; \
    elif [ -d /tmp/src/app ]; then \
        cp -r /tmp/src/app /app/app; \
    else \
        echo "ERROR: FastAPI app directory not found" && find /tmp/src -maxdepth 3 && exit 1; \
    fi && \
    if [ -d /tmp/src/web-app ]; then \
        cp -r /tmp/src/web-app /app/web-app; \
    elif [ -d /tmp/src/policyguard-ai/web-app ]; then \
        cp -r /tmp/src/policyguard-ai/web-app /app/web-app; \
    fi && \
    rm -rf /tmp/src && \
    useradd -m -u 10001 policyguard && \
    mkdir -p /app/data/chroma_store /app/data/.cache && \
    chown -R policyguard:policyguard /app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${PORT:-8000}/api/v1/health" || exit 1

# Fix Fly volume ownership on boot, drop to non-root policyguard user, and launch single-worker Uvicorn behind Fly Proxy
CMD ["sh", "-c", "mkdir -p /app/data/chroma_store /app/data/.cache && chown -R policyguard:policyguard /app/data && exec gosu policyguard uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers ${UVICORN_WORKERS:-1} --proxy-headers --forwarded-allow-ips='*' --timeout-keep-alive 65"]
