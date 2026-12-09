#!/bin/sh
set -eu

# Ensure persistent volume (/app/data) is writable by non-root policyguard user on Fly.io
mkdir -p /app/data/chroma_store /app/data/.cache
chown -R policyguard:policyguard /app/data

exec gosu policyguard uvicorn app.main:app \
  --host 0.0.0.0 \
  --port "${PORT:-8000}" \
  --workers "${UVICORN_WORKERS:-1}" \
  --proxy-headers \
  --forwarded-allow-ips="*" \
  --timeout-keep-alive 65
