FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    ENVIRONMENT=production \
    PORT=8000 \
    DATABASE_URL=sqlite:////app/data/policyguard.db \
    CHROMA_STORE_PATH=/app/data/chroma_store

WORKDIR /app

# Install Tesseract OCR, OpenMP (required by onnxruntime/chromadb), and TLS certs
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    libtesseract-dev \
    libgomp1 \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Upgrade pip and prefer pre-built wheels to avoid slow/OOM source builds on Fly.io
COPY backend/requirements.txt ./requirements.txt
RUN python -m pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir --prefer-binary -r requirements.txt

# Copy backend application and bundled Web/Desktop UI
COPY backend/app ./app
COPY web-app ./web-app

# Prepare persistent data directory and non-root runtime user
RUN useradd -m -u 10001 policyguard && \
    mkdir -p /app/data/chroma_store && \
    chown -R policyguard:policyguard /app

USER policyguard

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${PORT:-8000}/api/v1/health" || exit 1

# Single async worker prevents SQLite/ChromaDB lock contention; --proxy-headers preserves client IPs behind Fly Proxy
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --proxy-headers --forwarded-allow-ips='*'"]
