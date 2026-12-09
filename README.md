# PolicyGuard AI v3.0 (Zero-Trust Edition)

<p align="center">
  <img src="assets/policyguard-icon.png" alt="PolicyGuard AI Icon" width="120" />
</p>

Production-ready policy intelligence platform by **Raj Rawat**, combining a secured **FastAPI v3.0** backend, **19-extension document parsing + OCR**, **pre-LLM PII redaction**, **tenant-bound AES-256-GCM encryption**, **ChromaDB citation-backed RAG & 5-axis Risk Radar**, a **Manifest V3 Chrome Extension**, and a modern **Obsidian/Frost Web & Desktop Dashboard**.

For the full technical reference and user manual, read [THE_POLICY_GUARD_WITH_AI.md](THE_POLICY_GUARD_WITH_AI.md).

---

## Architecture & Five Security Defense Layers

1. **AES-256-GCM Encryption at Rest (Tenant AAD-Bound)**: Policy text, extracted JSON insights, and Q&A history are encrypted with a 256-bit key and bound to each user's `user_id` via GCM Associated Authenticated Data (AAD).
2. **Pre-LLM PII & Secret Redaction**: Emails, phone numbers, SSNs/national IDs, IBANs, IPv4 addresses, API secrets (`AKIA...`, `AIza...`, `sk-...`, `ghp_...`), and Luhn-validated credit card numbers are masked (`[REDACTED_EMAIL]`, etc.) before any external LLM call.
3. **Strict Tenant Isolation**: Every SQLAlchemy record and ChromaDB chunk is tagged with `user_id` and filtered against the authenticated JWT.
4. **Hardened Auth & Session Control**: Bcrypt (12 rounds) password hashing, HS256 JWT access tokens + rotating refresh tokens, JTI revocation on logout, password change with session rotation (`/api/v1/auth/change-password`), session-wide revocation (`/api/v1/auth/logout-all`), and brute-force account lockout.
5. **Upload & API Defense**: 15 MB upload cap, 2 MB JSON payload guard, filename sanitization, magic-byte file signature verification, `slowapi` rate limiting, and strict security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Strict-Transport-Security`, `Cross-Origin-Opener-Policy`, `Referrer-Policy`, `Content-Security-Policy`, `Cache-Control: no-store`).

---

## Quick Start (Windows PowerShell)

1. Copy `backend/.env.example` to `backend/.env` and generate strong keys:
   ```powershell
   python -c "import os, base64, secrets; print('JWT_SECRET_KEY=' + secrets.token_hex(32)); print('AES_ENCRYPTION_KEY=' + base64.b64encode(os.urandom(32)).decode())"
   ```
   *(Optional)* Add `GEMINI_API_KEY=...` in `backend/.env` for live Gemini 2.5 Flash analysis (without it, PolicyGuard AI runs automatically in **Local Heuristic Mode**).
2. Install backend dependencies:
   ```powershell
   cd backend
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. Start the application:
   ```powershell
   cd ..
   .\start_dev.ps1
   ```
   - Single-port Full-Stack App: `http://127.0.0.1:8000` (Swagger Docs: `http://127.0.0.1:8000/docs`)
   - Standalone Web Dev Server: `http://127.0.0.1:5500`
4. Load the Chrome Extension via `chrome://extensions/` → **Developer mode** → **Load unpacked** → select `extension/`.

---

## Production Deployment (Fly.io, Render & Docker)

- **Fly.io Deployment (Clean Build `--no-cache`):**
  Included [fly.toml](fly.toml) and [Dockerfile](Dockerfile) configure `1 GB` RAM (required for ChromaDB/ONNX), `/app/data` persistence, `--proxy-headers`, single-worker SQLite/Chroma safety, and `/api/v1/health` checks:
  ```powershell
  fly auth login
  fly apps create policyguardai
  fly volumes create policyguard_data --size 1 --region iad
  fly secrets set ENVIRONMENT=production JWT_SECRET_KEY="<64-char-hex>" AES_ENCRYPTION_KEY="<b64-32-byte-key>" ALLOWED_ORIGINS="https://policyguardai.fly.dev"
  fly deploy --no-cache
  ```
- **Single-Container PaaS (Render / Railway):** Included [Dockerfile](Dockerfile), [Procfile](Procfile), and [render.yaml](render.yaml) serve both the Web Dashboard and FastAPI API on one port with `/api/v1/health` readiness probes.
- **Docker Compose (Backend + Nginx):**
  ```bash
  docker compose up -d --build
  ```
- **Desktop & Mobile:** Wrap `web-app/` in Tauri or Electron for Windows/macOS/Linux, or point a React Native (Expo) app at `/api/v1/...` using `expo-secure-store`.

---

## Automated Tests & CI

```powershell
cd backend
.\venv\Scripts\python.exe -m pytest -v
```

GitHub Actions workflow [ci.yml](.github/workflows/ci.yml) runs secret hygiene checks, extension manifest validation, the full `pytest` suite, and a Docker container healthcheck smoke test on every push and pull request.
