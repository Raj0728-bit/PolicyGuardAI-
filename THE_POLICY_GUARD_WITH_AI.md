# THE POLICY GUARD WITH AI

**A Complete Technical Architecture, Security Blueprint, and User Handbook for PolicyGuard AI (Zero-Trust Edition v3.0)**

**Author:** Raj Rawat  
**Project:** PolicyGuard AI (`policyguard-ai`)  
**Version:** 3.0.0 (Zero-Trust Production Edition)  
**Date:** December 2026  

---

## Preface

Every digital product, cloud platform, employment contract, insurance agreement, and mobile application asks users and organizations to click *"I Agree"* on dense legal documents running thousands of words. Buried inside those clauses are mandatory binding arbitration waivers, class-action waivers, silent auto-renewal billing traps, broad AI training licenses, and third-party data-monetization rights.

At the same time, pasting confidential HR policies, vendor agreements, or internal compliance documents into standard public AI chatbots introduces a second risk: **sensitive Personally Identifiable Information (PII)**—emails, phone numbers, Social Security numbers, payment cards, IBANs, and API credentials—can be transmitted to external servers in plain text and stored without tenant-level cryptographic isolation.

**PolicyGuard AI** (*The Policy Guard With AI*) was engineered by **Raj Rawat** to solve both problems simultaneously. It combines a five-layer zero-trust **FastAPI** backend, a **19-extension multi-format parser** with OCR fallback, a **pre-LLM PII & secret redaction engine**, **tenant-bound AES-256-GCM encryption at rest**, **ChromaDB citation-backed RAG**, an interactive **5-Axis Risk Radar Web/Desktop Dashboard**, and a **Manifest V3 Chrome Browser Extension**.

This book documents the entire system from end to end—every architectural decision, security defense layer, file, database model, API endpoint, testing suite, deployment configuration, and a complete step-by-step **How to Use** guide for web, desktop, and browser extension users.

---

## Table of Contents

1. [Chapter 1 — Project Vision & Core Capabilities](#chapter-1--project-vision--core-capabilities)
2. [Chapter 2 — System Architecture & Project Structure](#chapter-2--system-architecture--project-structure)
3. [Chapter 3 — The Five Security Defense Layers](#chapter-3--the-five-security-defense-layers)
4. [Chapter 4 — Multi-Format Document Parsing & OCR Engine](#chapter-4--multi-format-document-parsing--ocr-engine)
5. [Chapter 5 — AI Intelligence, 5-Axis Risk Radar & RAG Engine](#chapter-5--ai-intelligence-5-axis-risk-radar--rag-engine)
6. [Chapter 6 — Database Schema & Encrypted Data Models](#chapter-6--database-schema--encrypted-data-models)
7. [Chapter 7 — Complete REST API Reference](#chapter-7--complete-rest-api-reference)
8. [Chapter 8 — Complete User Guide: How to Install, Run & Use the Project](#chapter-8--complete-user-guide-how-to-install-run--use-the-project)
9. [Chapter 9 — Automated Testing & Cross-Device QA Verification](#chapter-9--automated-testing--cross-device-qa-verification)
10. [Chapter 10 — Production Deployment (Docker, Nginx, Render, Desktop & Mobile)](#chapter-10--production-deployment-docker-nginx-render-desktop--mobile)
11. [Appendix — Environment Variables, Supported Formats & Quick Commands](#appendix--environment-variables-supported-formats--quick-commands)

---

## Chapter 1 — Project Vision & Core Capabilities

### 1.1 The Problem PolicyGuard AI Solves

Organizations and everyday users face three recurring challenges when reviewing legal, privacy, and compliance policies:

1. **Clause Complexity & Hidden Traps:** Critical obligations, renewal windows, indemnification clauses, and data-selling provisions are frequently buried deep inside lengthy agreements.
2. **PII & Secret Exposure:** Sensitive documents often contain real names, emails, phone numbers, SSNs, credit card numbers, IBANs, IP addresses, or internal API tokens that must never be sent raw to an external LLM API.
3. **Fragmented Tooling:** Users read policies across multiple surfaces—downloaded PDFs/DOCX files on desktop, spreadsheets/presentations at work, and live web pages in Chrome.

### 1.2 Core Platform Capabilities

PolicyGuard AI unifies all of these workflows under one secured API:

- **Multi-Format Document Ingestion (19 File Extensions):** Parses PDF (with Tesseract OCR fallback for scanned documents), Word (`.docx`), Excel (`.xlsx`), PowerPoint (`.pptx`), HTML/XML, JSON, CSV, Markdown, plain text, YAML, logs, RTF, and image files (`.png`, `.jpg`, `.jpeg`, `.webp`).
- **Pre-LLM PII & Secret Scrubbing:** Masks emails, phone numbers, SSN/national IDs, IBANs, IPv4 addresses, API keys (`AKIA...`, `AIza...`, `sk-...`, `ghp_...`), and Luhn-validated credit card numbers *before* any LLM analysis or storage.
- **8-Category Classification & Risk Scoring (0–100):** Categorizes every document into one of eight compliance domains (*Privacy Policy*, *Terms of Service*, *HR & Employment*, *Compliance & Regulatory*, *Insurance Policy*, *Information Security*, *Financial & Billing*, *Legal & Contracts*) and calculates an overall risk score and risk level (`Low`, `Medium`, `High`).
- **5-Axis Risk Radar:** Maps each policy across five risk pillars—*Data Sharing*, *Legal Waivers*, *Billing Traps*, *Unilateral Terms*, and *Retention & Telemetry*—visualized as an interactive SVG radar polygon and metric bars.
- **Resilient Dual AI Engine:** Uses **Google Gemini 2.5 Flash** (`gemini-2.5-flash`) with strict Pydantic JSON schemas when `GEMINI_API_KEY` is configured, and seamlessly falls back to a deterministic **Local Heuristic Engine** when running offline or without an API key.
- **Tenant-Isolated Citation-Backed RAG Q&A:** Chunks policies into ChromaDB with strict `user_id` + `doc_id` metadata filtering, persists encrypted Q&A history, and returns `[Section #]` citations with expandable source excerpts.
- **Side-by-Side Policy Comparison:** Compares any two policies in a user's vault across risk delta, data privacy, user rights, liability/termination, and billing/renewal.
- **Zero-Trust Web/Desktop Dashboard & Chrome Extension:** Responsive desktop + mobile web studio (`web-app/`) and Manifest V3 Chrome Extension (`extension/`) with live webpage scanning, on-page clause highlighting, and inline popup Q&A.

---

## Chapter 2 — System Architecture & Project Structure

### 2.1 Complete Repository Map

```text
policyguard-ai/
├── .dockerignore                  # Excludes venv, caches, local DBs, and .env from Docker builds
├── .gitignore                     # Prevents committing secrets, venv, DBs, and Chroma stores
├── Dockerfile                     # Production container (Python 3.12-slim + Tesseract OCR + non-root user)
├── docker-compose.yml             # Multi-service orchestration (FastAPI backend + Nginx web proxy)
├── nginx.conf                     # Reverse proxy routing /api/ to backend and serving web-app/
├── render.yaml                    # Render cloud deployment blueprint
├── start_dev.ps1                  # One-command Windows PowerShell launcher (ports 8000 & 5500)
├── README.md                      # Quick start and deployment documentation
├── THE_POLICY_GUARD_WITH_AI.md    # Complete project book (this handbook)
├── backend/
│   ├── .env                       # Local runtime secrets (auto-generated 256-bit AES & JWT keys)
│   ├── .env.example               # Safe configuration template for deployments
│   ├── requirements.txt           # Python dependencies
│   ├── app/
│   │   ├── __init__.py            # Package marker
│   │   ├── main.py                # FastAPI v3.0.0 app, middleware, rate limiter, all REST endpoints
│   │   ├── security.py            # Bcrypt, JWT access/refresh, AES-256-GCM AAD, PII redactor, magic bytes
│   │   ├── database.py            # SQLAlchemy models & session management (SQLite/PostgreSQL)
│   │   ├── parser.py              # 19-extension multi-format document & OCR parser
│   │   └── ai_engine.py           # ChromaDB RAG, Gemini 2.5 Flash schemas, Local Heuristic fallback
│   └── tests/
│       └── test_policyguard.py    # End-to-end cryptography, PII, parser, isolation, and API test suite
├── extension/                     # Manifest V3 Chrome Browser Extension (v3.0.0)
│   ├── manifest.json              # Extension permissions, host_permissions, content_scripts
│   ├── content.js                 # Noise-stripped DOM text extraction, policy link detection, highlighter
│   ├── popup.html                 # Extension popup UI shell
│   ├── popup.css                  # Dark glassmorphic extension styling
│   └── popup.js                   # Auth/JWT storage, active-tab scan, brief copy, inline Q&A
└── web-app/                       # Modern Web & Desktop Dashboard (Tauri/Electron-ready)
    ├── index.html                 # Single-page console, modals, Command Palette, KPIs, 3 main views
    ├── styles.css                 # Obsidian glassmorphic design system + desktop/mobile responsiveness
    └── app.js                     # Client state, refresh token rotation, SVG Risk Radar, Vault, RAG, Compare
```

### 2.2 End-to-End Secure Data Pipeline

```text
[Client: Web Dashboard / Chrome Extension / Desktop / Mobile]
                        │
                        │ HTTPS / Bearer HS256 JWT
                        ▼
[FastAPI Security Middleware (main.py)]
  ├── 1. IP Rate Limiting (slowapi)
  ├── 2. 2 MB JSON Body Guard / 15 MB Upload Cap
  ├── 3. Filename Sanitization + Magic-Byte Signature Check
  └── 4. Security Headers (HSTS, X-Frame-Options, CSP, No-Store)
                        │
                        ▼
[Parser Engine (parser.py)]
  └── Extracts text + word_count + page_count (PyMuPDF + Tesseract OCR fallback)
                        │
                        ▼
[Pre-LLM Redactor (security.py)]
  └── Masks Emails, Phones, SSNs, Luhn Credit Cards, IBANs, IPs, API Secrets
                        │
           ┌────────────┴────────────┐
           ▼                         ▼
[AI Engine (ai_engine.py)]    [AES-256-GCM + Tenant AAD (security.py)]
  ├── Gemini 2.5 Flash          ├── Encrypts redacted_text (aad=user_id)
  │   OR Local Heuristic        ├── Encrypts analysis_json (aad=user_id)
  └── Indexes chunks in         └── Encrypts QAHistory (aad=user_id)
      ChromaDB tagged with                  │
      {user_id, doc_id}                     ▼
                              [SQLite / PostgreSQL (database.py)]
```

---

## Chapter 3 — The Five Security Defense Layers

Security in PolicyGuard AI is enforced defensively across cryptography, privacy, tenant isolation, authentication, and network transport inside `backend/app/security.py`, `backend/app/database.py`, and `backend/app/main.py`.

### Layer 1: AES-256-GCM Encryption at Rest with Tenant AAD Binding

- **Algorithm:** Authenticated Encryption with Associated Data (`AESGCM`) using a 256-bit (32-byte) key loaded from `AES_ENCRYPTION_KEY` (Base64-encoded) in `.env`.
- **Unique Nonce per Record:** Every call to `encrypt_text(plaintext, aad=user_id)` generates a fresh 12-byte cryptographic nonce (`os.urandom(12)`), prepends it to the ciphertext, and Base64-encodes the payload.
- **Cryptographic Tenant Binding (AAD):** Policy text (`encrypted_text`), structured insights (`encrypted_analysis_json`), and Q&A records (`encrypted_question`, `encrypted_answer`) bind the owner's `user_id` as GCM Associated Authenticated Data. Even if an attacker copied an encrypted row from User A into User B's record, decryption under User B's `user_id` AAD fails authentication immediately.
- **Integrity Verification:** In `production` mode (`ENVIRONMENT=production`), the application refuses to start unless `JWT_SECRET_KEY` and a valid 32-byte `AES_ENCRYPTION_KEY` are explicitly configured.

### Layer 2: Pre-LLM PII & Secret Redaction Engine

Before policy text is ever sent to Gemini or stored in the vault, `redact_pii(text)` executes a multi-stage scrubbing pass:

1. **Luhn-Validated Credit Card Detection:** Matches 13–19 digit sequences (with optional spaces or hyphens) and runs `_luhn_valid()` before masking as `[REDACTED_CREDIT_CARD]`. This prevents false positives on policy IDs, timestamps, or phone extensions.
2. **Credential & API Key Scrubbing (`[REDACTED_API_SECRET]`):** Detects AWS access keys (`AKIA...`), Google API keys (`AIza...`), OpenAI-style secret keys (`sk-...`), and GitHub personal tokens (`ghp_...`).
3. **Personal Identifiers:**
   - `[REDACTED_EMAIL]` — Standard email addresses.
   - `[REDACTED_SSN_OR_ID]` — `XXX-XX-XXXX` and 12-digit space-grouped national IDs.
   - `[REDACTED_IBAN]` — International Bank Account Numbers.
   - `[REDACTED_PHONE]` — International and US phone formats.
   - `[REDACTED_IP_ADDRESS]` — IPv4 network addresses.
4. **Telemetry Without Exposure:** Only the aggregate `pii_redacted_count` and category counts (`pii_breakdown_json`, e.g., `{"EMAIL": 1, "PHONE": 1}`) are stored—raw sensitive values are discarded.

### Layer 3: Strict Tenant Isolation

- **Relational Database Isolation:** Every `PolicyDocument` and `QAHistory` query filters strictly by `PolicyDocument.user_id == user["user_id"]` derived from the verified JWT `sub` claim. Cross-tenant `GET`, `POST`, or `DELETE` attempts return `404 Document not found`.
- **Vector Store Isolation:** Every chunk stored in ChromaDB (`policyguard_chunks`) carries metadata `{"user_id": user_id, "doc_id": doc_id, "chunk_index": i}`. Every RAG query enforces `where={"$and": [{"user_id": user_id}, {"doc_id": doc_id}]}`.
- **Right-to-be-Forgotten Purge:** `DELETE /api/v1/documents/{doc_id}` deletes ChromaDB embeddings (`delete_document_chunks(doc_id)`), deletes all matching `QAHistory` rows, deletes the `PolicyDocument` record, and writes a `DOC_PURGE` audit entry.

### Layer 4: Hardened Authentication & Session Control

- **Password Policy & Hashing:** `validate_password_strength()` requires 8–128 characters, both letters and digits, and blocks common weak passwords (`password123`, `12345678`, etc.). Passwords are salted and hashed with **bcrypt** at 12 rounds (`bcrypt.gensalt(rounds=12)`).
- **HS256 Access + Rotating Refresh Tokens:**
  - Access tokens (`type: "access"`, default 120 minutes) and refresh tokens (`type: "refresh"`, default 7 days) each carry a unique `jti` UUID and the user's `tv` (`token_version`).
  - Calling `/api/v1/auth/refresh` verifies the refresh token, records its `jti` in `RevokedToken` (preventing replay attacks), and returns a fresh token pair.
- **Immediate Session Revocation:**
  - `/api/v1/auth/logout` revokes the active access and refresh `jti` values and purges expired `RevokedToken` rows.
  - `/api/v1/auth/logout-all` and `/api/v1/auth/change-password` increment `User.token_version`, invalidating every active session across Web, Desktop, Chrome Extension, and Mobile instantly.
- **Brute-Force Lockout:** Five consecutive failed logins on `/api/v1/auth/login` lock the account for 15 minutes (`HTTP 429`) and log `AUTH_LOCKED` in `SecurityAuditLog`.

### Layer 5: Upload, Input & HTTP Defense

- **File Size & JSON Body Caps:** File uploads are capped at `15 MB` (`MAX_FILE_MB`, returning `HTTP 413`), and non-multipart JSON requests are capped at `2 MB` (`MAX_JSON_BYTES`, returning `HTTP 413`).
- **Filename Sanitization & Magic-Byte Verification:** `sanitize_filename()` strips directory traversal paths and unsafe characters. `validate_file_signature()` checks binary headers (`%PDF-` for PDFs, `PK\x03\x04` for DOCX/XLSX/PPTX, `\x89PNG` for PNGs, `\xff\xd8\xff` for JPEGs, `RIFF` for WEBP) and rejects null-byte binary payloads disguised as text formats.
- **Rate Limiting (`slowapi`):** IP-based throttling protects registration (`10/min`), login (`15/min`), refresh (`30/min`), password changes (`10/hr`), uploads (`25/hr`), webpage scans (`40/hr`), Q&A (`60/hr`), and comparisons (`30/hr`).
- **HTTP Security Headers & Safe Errors:** Every response includes `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Strict-Transport-Security`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, and `X-Permitted-Cross-Domain-Policies: none`. API routes add `Cache-Control: no-store, max-age=0` and `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`. Unhandled exceptions return a generic `500` JSON body without leaking stack traces.

---

## Chapter 4 — Multi-Format Document Parsing & OCR Engine

Implemented in `backend/app/parser.py`, `extract_document_data(filename, content)` validates extension and magic bytes before extracting text, page count, and word count across **19 extensions**:

| Format Group | Extensions | Parser & Behavior |
| :--- | :--- | :--- |
| **PDF** | `.pdf` | Extracts selectable text page-by-page with **PyMuPDF** (`pymupdf`). Automatically falls back to **200 DPI image rendering + Tesseract OCR** (`pytesseract`) if no selectable text is present. |
| **Word Documents** | `.docx` | Extracts non-empty paragraphs *and* table rows (`|`) via `python-docx`. |
| **Spreadsheets** | `.xlsx`, `.csv` | Iterates all workbook sheets and non-null cells via `openpyxl`, or parses CSV rows via Python `csv.reader`. |
| **Presentations** | `.pptx` | Extracts slide-by-slide shape text (`[Slide N]`) via `python-pptx`. |
| **Markup & Data** | `.html`, `.htm`, `.xml`, `.json` | Strips `<script>`, `<style>`, and `<noscript>` tags via `BeautifulSoup` before text extraction; pretty-prints validated JSON. |
| **Plain & Structured Text** | `.txt`, `.md`, `.yaml`, `.yml`, `.log`, `.rtf` | Decodes UTF-8 safely and strips RTF control codes via `_strip_rtf()`. |
| **Images (OCR)** | `.png`, `.jpg`, `.jpeg`, `.webp` | Opens with `Pillow` and extracts text via Tesseract OCR. Raises a clear message if the Tesseract system binary is not installed on `PATH`. |

---

## Chapter 5 — AI Intelligence, 5-Axis Risk Radar & RAG Engine

Implemented in `backend/app/ai_engine.py`, the AI engine operates in two seamless modes:

1. **Gemini 2.5 Flash Mode (`analysis_mode: "gemini"`):** Activated whenever a valid `GEMINI_API_KEY` is configured in `backend/.env`. Uses structured JSON output constrained by `PolicyAnalysisSchema` and `PolicyComparisonSchema` with low temperature (`0.1`) for deterministic compliance extraction.
2. **Local Heuristic Mode (`analysis_mode: "local_heuristic"`):** Activated automatically if `GEMINI_API_KEY` is unset, left as a placeholder, or if an external API call fails (`local_heuristic_fallback`). This guarantees the entire platform works offline and in zero-cost local development without crashing.

### 5.1 Structured Policy Output (`PolicyAnalysisSchema`)

Every analyzed document produces:
- `category`: One of the 8 predefined compliance categories.
- `risk_score`: Integer `0–100` (`Low < 40`, `Medium 40–69`, `High >= 70`).
- `risk_level`: `"Low"`, `"Medium"`, or `"High"`.
- `executive_summary`: Concise overview of the policy and risk posture.
- `red_flags`: List of flagged clauses, each containing `clause_summary`, `severity` (`Low`/`Medium`/`High`), `explanation`, `recommendation`, and `quote`.
- `key_obligations`: Extracted user duties and restrictions.
- `important_deadlines`: Numeric notice, cancellation, and renewal windows.
- `data_sharing_practices`: Assessment of third-party sharing, processors, or data monetization.
- `compliance_frameworks`: Detected regulatory frameworks (`GDPR`, `CCPA / CPRA`, `HIPAA`, `SOC 2`, `ISO 27001`, `PCI-DSS`).
- `suggested_questions`: Three tailored questions to jumpstart Q&A.
- `risk_dimensions`: Five 0–100 dimension scores (`data_monetization`, `legal_waivers`, `billing_traps`, `unilateral_control`, `retention_telemetry`).

### 5.2 Chunking & Citation-Backed RAG (`answer_policy_question`)

- Documents are split into overlapping 1,200-character chunks (200-character overlap) via `chunk_text()`.
- Chunks are indexed into ChromaDB (`policyguard_chunks`) tagged with `user_id` and `doc_id`.
- When a user asks a question, the query itself is scrubbed with `redact_pii()`, the top 5 matching sections are retrieved (with a keyword-scoring fallback over decrypted chunks if ChromaDB is unavailable offline), and the response includes exact `[Section #]` citations alongside expandable source excerpts (`sources`).

### 5.3 Policy Comparison (`compare_two_policies`)

Accepts any two policies belonging to the authenticated user and evaluates:
- `safer_policy` (`Policy A`, `Policy B`, or `Equivalent`)
- `risk_delta_summary`
- `data_privacy_diff`
- `user_rights_diff`
- `liability_termination_diff`
- `billing_renewal_diff`
- `detailed_comparison`

---

## Chapter 6 — Database Schema & Encrypted Data Models

Defined in `backend/app/database.py` using SQLAlchemy 2.x (SQLite for local dev, PostgreSQL for production):

1. **`users` (`User`)**
   - `id` (UUID PK), `email` (unique indexed), `full_name`, `password_hash` (bcrypt), `is_active`, `token_version` (integer), `failed_login_attempts`, `locked_until` (UTC timestamp), `created_at`.
2. **`policy_documents` (`PolicyDocument`)**
   - `id` (UUID PK), `user_id` (FK -> `users.id`, indexed), `filename`, `file_type`, `file_size_bytes`, `sha256_hash`, `word_count`, `page_count`, `category`, `risk_score`, `risk_level`, `analysis_mode`, `pii_redacted_count`, `pii_breakdown_json`, `encrypted_text` (AES-256-GCM + AAD), `encrypted_analysis_json` (AES-256-GCM + AAD), `created_at`.
3. **`qa_history` (`QAHistory`)**
   - `id` (UUID PK), `user_id` (FK), `doc_id` (FK), `encrypted_question` (AES-256-GCM + AAD), `encrypted_answer` (AES-256-GCM + AAD), `citations_json`, `created_at`.
4. **`revoked_tokens` (`RevokedToken`)**
   - `jti` (PK), `expires_at`, `revoked_at`. Automatically pruned of expired rows via `purge_expired_revoked_tokens()`.
5. **`security_audit_logs` (`SecurityAuditLog`)**
   - `id` (UUID PK), `user_id` (indexed, nullable for failed anonymous logins), `event_type`, `ip_address`, `status`, `detail`, `created_at`.

---

## Chapter 7 — Complete REST API Reference

Interactive Swagger documentation is available at `http://127.0.0.1:8000/docs`.

### Health & Metadata
| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | No | Service name, version (`3.0.0`), `/docs`, and `/api/v1/health` links. |
| `GET` | `/favicon.ico` | No | Returns SVG shield favicon (`200`). |
| `GET` | `/health`, `/api/v1/health` | No | Verifies DB (`SELECT 1`), AI mode, supported extensions, and defense layers. |

### Authentication & Session Security
| Method | Endpoint | Rate Limit | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/register` | `10/minute` | Creates user, validates password strength, returns `access_token` + `refresh_token`. |
| `POST` | `/api/v1/auth/login` | `15/minute` | Verifies bcrypt password, enforces 5-attempt lockout, returns token pair. |
| `POST` | `/api/v1/auth/refresh` | `30/minute` | Rotates refresh token (revokes old `jti`) and issues new token pair. |
| `POST` | `/api/v1/auth/logout` | Bearer | Revokes current access (and optional refresh) `jti`. |
| `POST` | `/api/v1/auth/logout-all` | Bearer | Increments `token_version` to invalidate all sessions globally. |
| `POST` | `/api/v1/auth/change-password` | `10/hour` | Verifies current password, updates hash, rotates `token_version`, returns new tokens. |
| `GET` | `/api/v1/auth/me` | Bearer | Returns authenticated user ID, email, and full name. |

### Documents, RAG Q&A, Comparison & Export
| Method | Endpoint | Rate Limit | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/documents/upload` | `25/hour` | Uploads file (max 15 MB), verifies magic bytes, parses, redacts PII, analyzes, encrypts, indexes. |
| `POST` | `/api/v1/documents/scan-text` | `40/hour` | Scans pasted or webpage text (50–500,000 chars); used by Web & Chrome Extension. |
| `GET` | `/api/v1/documents` | Bearer | Lists tenant documents with optional `?q=`, `?category=`, `?risk_level=` filters. |
| `GET` | `/api/v1/documents/{doc_id}` | Bearer | Decrypts full policy insights, masked text preview, and Q&A history. |
| `GET` | `/api/v1/documents/{doc_id}/export` | Bearer | Exports audit report as `?format=markdown` or `?format=json`. |
| `POST` | `/api/v1/documents/{doc_id}/qa` | `60/hour` | Runs tenant-isolated RAG Q&A and stores encrypted Q&A history. |
| `POST` | `/api/v1/documents/compare` | `30/hour` | Compares `doc_id_a` vs `doc_id_b` across privacy, rights, liability, and billing. |
| `DELETE` | `/api/v1/documents/{doc_id}` | Bearer | Right-to-be-forgotten purge of DB document, Q&A history, and ChromaDB chunks. |

### Security & GDPR Portability
| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/security/overview` | Bearer | Portfolio risk metrics, PII totals, category distribution, 5 defense layers, and last 25 audit logs. |
| `GET` | `/api/v1/security/export-all` | Bearer | Exports all decrypted policy insights for GDPR data portability. |

---

## Chapter 8 — Complete User Guide: How to Install, Run & Use the Project

This chapter is a complete hands-on manual for installing, launching, and operating every feature of **PolicyGuard AI**.

### 8.1 First-Time Installation & Local Startup (Windows PowerShell)

1. **Generate Cryptographic Keys (optional if using pre-generated `.env`):**
   ```powershell
   python -c "import os, base64, secrets; print('JWT_SECRET_KEY=' + secrets.token_hex(32)); print('AES_ENCRYPTION_KEY=' + base64.b64encode(os.urandom(32)).decode())"
   ```
2. **Configure `backend/.env`:**
   - Copy `backend/.env.example` to `backend/.env` if not already present.
   - Paste your `JWT_SECRET_KEY` and `AES_ENCRYPTION_KEY`.
   - *(Optional)* Set `GEMINI_API_KEY=<your_google_ai_studio_key>` to enable live Gemini 2.5 Flash analysis. Leave it as `your_gemini_api_key_here` to run in offline **Local Heuristic Mode**.
3. **Create the Python Virtual Environment & Install Dependencies:**
   ```powershell
   cd c:\POLICYGUARDPROJECT\policyguard-ai\backend
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
4. **Launch Both Servers in One Command:**
   From `c:\POLICYGUARDPROJECT\policyguard-ai`:
   ```powershell
   .\start_dev.ps1
   ```
   This opens:
   - **FastAPI Backend:** `http://127.0.0.1:8000` (API Docs: `http://127.0.0.1:8000/docs`)
   - **Web Dashboard:** `http://127.0.0.1:5500`

*(Alternative manual launch: run `uvicorn app.main:app --reload --port 8000` inside `backend/` and `python -m http.server 5500` inside `web-app/`.)*

---

### 8.2 Using the Web & Desktop Dashboard (`http://127.0.0.1:5500`)

#### Step 1: Create an Account or Sign In
1. Open `http://127.0.0.1:5500` in Chrome, Edge, or any modern browser (or launch your Tauri/Electron desktop wrapper).
2. Click **Create Account**, enter your **Full Name** (optional), **Email**, and a strong **Password** (minimum 8 characters including letters and numbers; watch the live Password Strength meter).
3. Verify the **Backend API Endpoint** defaults to `http://127.0.0.1:8000/api/v1` (leave as-is for local runs).
4. Click **Create Encrypted Account**. You are logged directly into the Zero-Trust Console.
5. Check the top bar: you should see **`API v3.0.0 Online`** and either **`AI Engine: Gemini 2.5 Flash`** or **`AI Engine: Local Heuristic Mode`**.

#### Step 2: Analyze a Policy Document (Two Ways)
- **Method A — File Upload (19 Formats):**
  1. In the **Ingest & Analyze Policy** panel, ensure **File Upload** is selected.
  2. Drag and drop any `.pdf`, `.docx`, `.xlsx`, `.pptx`, `.html`, `.xml`, `.json`, `.csv`, `.md`, `.txt`, `.rtf`, or image (`.png`/`.jpg`/`.webp`) up to **15 MB** onto the dropzone, or click the dropzone to browse.
  3. Click **Analyze Securely**.
- **Method B — Paste Policy Text or Try a Quick Demo Preset:**
  1. Click **Paste Policy / Text**.
  2. Either paste your own Privacy Policy / Terms of Service text, **or** click one of the 1-click **Quick Demo Presets** (*High-Risk AdTech Privacy*, *SaaS Auto-Renew Terms*, or *Clean GDPR Policy*).
  3. Click **Scan & Encrypt Text**.

#### Step 3: Inspect Real-Time Policy Intelligence
Once analyzed, the document opens automatically in the **Policy Intelligence** panel:
1. **Risk Gauge & Metadata:** View the animated 0–100 Risk Score Gauge, category badge, `Low`/`Medium`/`High Risk` badge, word/page count, PII scrubbed count, Executive Summary, and detected compliance frameworks (`GDPR`, `CCPA / CPRA`, `SOC 2`, etc.).
2. **5-Axis Risk Radar:** Inspect the interactive SVG spider chart and the five breakdown bars (*Data Sharing*, *Legal Waivers*, *Billing Traps*, *Unilateral Terms*, *Telemetry*).
3. **Explore the Four Insight Subtabs:**
   - **Red Flags & Clauses:** Filter flagged clauses by `All`, `High`, `Medium`, or `Low` severity; inspect exact policy quotes and actionable recommendations.
   - **Obligations & Deadlines:** Review user obligations and numeric notice/cancellation deadlines.
   - **PII & Data Sharing:** Inspect third-party data-sharing disclosures, exact PII redaction counts by type (e.g., `EMAIL: 1`, `PHONE: 1`), and the document's **SHA-256 integrity hash**.
   - **Masked Text Preview:** Read the stored policy text with `[REDACTED_*]` placeholders confirming no raw PII was retained or sent to external LLMs.

#### Step 4: Ask Questions with Citation-Backed RAG Q&A
1. Look at the **Citation-Backed Policy Q&A** panel on the right.
2. Click any **Suggested Prompt** chip (e.g., *"Can my personal data be shared with or sold to third parties?"*) or type your own question and click **Ask AI**.
3. PolicyGuard AI retrieves relevant sections from ChromaDB, returns a citation-backed answer with `[Section #]` pills, and provides an expandable **"Inspect retrieved policy excerpts"** drawer so you can verify every claim against the source text.
4. All Q&A exchanges are encrypted at rest and reload automatically whenever you reopen that document from the **Encrypted Vault**.

#### Step 5: Filter, Search, Export, or Purge Documents in Your Vault
- **Search & Filter:** Use the left sidebar **Encrypted Vault** search box (matches filename, category, and executive summary) alongside the **Category** and **Risk Level** dropdowns.
- **Quick Jump (`Ctrl+K` / `⌘K`):** Press `Ctrl+K` (or click **⌘K Quick Jump**) to jump straight to any view, Account Settings, or document.
- **Export Reports:** Click **Copy Brief** for a clipboard summary, **Export MD** to download a formatted Markdown compliance audit report, or **JSON** for machine-readable output.
- **Right-to-be-Forgotten Purge:** Click **Purge** -> confirm in the custom modal to permanently delete the encrypted document, Q&A history, and ChromaDB embeddings.

#### Step 6: Compare Two Policies Side-by-Side
1. Click **Policy Compare** in the left navigation.
2. Select **Policy A** and **Policy B** from your vault dropdowns.
3. Click **Compare Policies** to view the dual Risk Scoreboard, **Safer Policy Determination**, and structured comparisons across *Data Privacy*, *User Rights*, *Liability & Termination*, and *Billing & Renewal*.

#### Step 7: Security Center, Password Rotation & GDPR Backup
1. Click **Security & Audit** in the navigation to inspect the **Five Defense Layers**, **Category Telemetry**, and your real-time **Security Audit Trail** (logins, scans, exports, purges).
2. Click **Account** (top bar or sidebar profile chip) to:
   - **Update Password & Rotate Sessions** (invalidates all old JWTs across every device).
   - **Export Full GDPR Backup (JSON)** (downloads all decrypted policy insights in your vault).
   - **Revoke All Sessions** (invalidates every active session across Web, Extension, and Mobile).

#### Step 8: Mobile & Tablet Usage (`<= 1080px` / `390×844`)
- On mobile screens, the sidebar collapses automatically to maximize screen space. Tap **☰ Menu & Vault** in the top bar to slide open your navigation and Encrypted Vault, and tap a document or **Close** (or the backdrop) to dismiss it.
- The File Upload dropzone, 5-Axis Risk Radar, Q&A form, Policy Compare, and Security Audit Trail automatically stack into clean vertical cards with zero horizontal scrolling.

---

### 8.3 Using the Chrome Browser Extension (`extension/`)

1. **Load the Extension in Chrome / Edge:**
   - Open `chrome://extensions/` in your browser.
   - Toggle **Developer mode** ON (top right).
   - Click **Load unpacked** and select `c:\POLICYGUARDPROJECT\policyguard-ai\extension`.
   - Pin **PolicyGuard AI** to your browser toolbar.
2. **Connect Your Account (Two Options):**
   - **Fastest:** In the Web Dashboard, click **Copy Extension JWT**, then open the extension popup, click the gear icon (`⚙`), paste the token, and click **Save Token**.
   - **Direct Sign-In:** Click the gear icon (`⚙`), switch to the **Sign In** tab, enter your email and password, and click **Sign In & Connect**.
3. **Scan Any Webpage Policy:**
   - Visit any website's Privacy Policy, Terms of Service, or Cookie Policy page.
   - Open the **PolicyGuard AI** extension popup and click **Scan Active Page Policy**.
   - `content.js` strips navigation/footer/script clutter and sends clean text to `/api/v1/documents/scan-text`.
   - Inspect the Risk Score bar, category pill, PII scrubbed count, Red Flags, and detected **Policy Links** found on the page.
4. **Highlight Risky Clauses & Ask Questions Inline:**
   - Click **Highlight on Page** to outline and scroll directly to flagged clauses inside the active webpage.
   - Click **Copy Brief** to copy a quick summary, or type a question in the bottom popup input and click **Ask** to query the scanned page using the same citation-backed RAG backend.

---

## Chapter 9 — Automated Testing & Cross-Device QA Verification

### 9.1 Running the Backend Test Suite (`pytest`)

All automated tests live in `backend/tests/test_policyguard.py` and run against isolated temporary SQLite and ChromaDB directories:

```powershell
cd c:\POLICYGUARDPROJECT\policyguard-ai\backend
.\venv\Scripts\python.exe -m pytest -v
```

**Verified Test Coverage (6/6 Passing):**
1. `test_aes_gcm_aad_tenant_isolation`: Verifies AES-256-GCM encryption/decryption succeeds under owner AAD and raises an exception under another user's AAD.
2. `test_pii_redaction_and_luhn_accuracy`: Verifies emails, phones, SSNs, Luhn-valid credit cards, IPv4s, and API secrets are scrubbed while non-Luhn policy reference numbers remain intact.
3. `test_password_and_magic_byte_validation`: Verifies password strength rules, bcrypt hashing, and rejection of disguised binary executables claiming `.pdf` or `.txt`.
4. `test_multiformat_parsers`: Dynamically builds real in-memory PDF, DOCX, XLSX, PPTX, HTML, and JSON files and verifies accurate text extraction.
5. `test_end_to_end_api_security_isolation_and_rag`: Tests `/`, `/favicon.ico`, `/api/v1/health`, security headers, User A vs. User B strict tenant isolation (`404` on cross-tenant access), upload, scan-text, RAG Q&A citations, Policy Compare, Markdown export, Security Overview, GDPR export, password change token invalidation, refresh-token replay rejection (`401`), document purge (`DELETE`), and logout token revocation.
6. `test_bruteforce_account_lockout`: Verifies 5 consecutive failed logins trigger an `HTTP 429` temporary lockout.

### 9.2 Browser QA Verification (Desktop & Mobile)

The live application (`http://127.0.0.1:5500` + `http://127.0.0.1:8000`) was verified end-to-end across both:
- **Desktop (`1440×900`):** Verified zero console errors, zero `404`s, zero failed requests, Quick Demo Presets, 5-Axis Risk Radar SVG + bars, single-row insight subtabs, Red Flag severity filters, custom Purge modal, `Ctrl+K` Command Palette, Account modal, and Policy Compare scoreboard.
- **Mobile (`390×844`):** Verified zero horizontal overflow, collapsible `Menu & Vault` drawer, stacked File Upload dropzone, stacked Risk Radar + bars, and responsive stacked Security Audit Trail cards with no clipped columns.

---

## Chapter 10 — Production Deployment (Docker, Nginx, Render, Desktop & Mobile)

### 10.1 Docker Compose Deployment (Recommended)

A complete multi-container setup is included in `docker-compose.yml`, `Dockerfile`, and `nginx.conf`:

1. Update `backend/.env` with strong production keys, `ENVIRONMENT=production`, `GEMINI_API_KEY`, and your production `ALLOWED_ORIGINS`.
2. Build and launch:
   ```bash
   docker compose up -d --build
   ```
   - `policyguard-web` (Nginx) serves `web-app/` on port `5500` and proxies `/api/` to `backend:8000` with `client_max_body_size 16M`.
   - `policyguard-backend` runs `uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 2` as non-root user `policyguard` with persistent volume `policyguard_data`.

### 10.2 Cloud PaaS (Render / Railway / AWS ECS)

- Use `render.yaml` and `Dockerfile` for single-click container deployment with `/api/v1/health` readiness probes.
- For high concurrency, swap `DATABASE_URL` in `.env` from SQLite to a managed **PostgreSQL** instance (e.g., Supabase, Neon, or AWS RDS) and place the API behind HTTPS/TLS.

### 10.3 Native Desktop & Mobile Extensions

- **Desktop App (Tauri or Electron):** Point Tauri (`npm create tauri-app`) or Electron directly at the `web-app/` folder and set `ALLOWED_ORIGINS` to include the desktop app origin.
- **Mobile App (React Native / Expo):** Reuse every `/api/v1/...` endpoint from an Expo app and persist the JWT access/refresh tokens in `expo-secure-store`.

---

## Appendix — Environment Variables, Supported Formats & Quick Commands

### A.1 Environment Variables (`backend/.env`)

| Variable | Default (Dev) | Purpose |
| :--- | :--- | :--- |
| `ENVIRONMENT` | `development` | Set to `production` to enforce strict key startup checks. |
| `JWT_SECRET_KEY` | Auto-generated hex | 64-character hex signing secret for HS256 JWTs. |
| `AES_ENCRYPTION_KEY` | Auto-generated B64 | Base64-encoded 32-byte (256-bit) key for AES-256-GCM. |
| `GEMINI_API_KEY` | Placeholder | Google Gemini API key (`local_heuristic` used if unset). |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Gemini model ID used for analysis, Q&A, and compare. |
| `DATABASE_URL` | `sqlite:///./policyguard.db` | SQLAlchemy connection string (SQLite or PostgreSQL). |
| `CHROMA_STORE_PATH` | `./chroma_store` | Persistent directory for ChromaDB embeddings. |
| `ALLOWED_ORIGINS` | `localhost:5500,...` | Comma-separated CORS origins (Chrome extensions auto-allowed). |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `120` | Access JWT lifetime in minutes. |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | Refresh JWT lifetime in days. |
| `MAX_FILE_MB` | `15` | Maximum upload size in megabytes. |

### A.2 All 19 Supported File Extensions

`csv`, `docx`, `htm`, `html`, `jpeg`, `jpg`, `json`, `log`, `md`, `pdf`, `png`, `pptx`, `rtf`, `txt`, `webp`, `xlsx`, `xml`, `yaml`, `yml`

### A.3 Quick Reference Commands

```powershell
# Launch Backend + Web Dashboard locally
.\policyguard-ai\start_dev.ps1

# Run full pytest security & integration suite
cd c:\POLICYGUARDPROJECT\policyguard-ai\backend
.\venv\Scripts\python.exe -m pytest -v

# Launch Docker Compose stack
cd c:\POLICYGUARDPROJECT\policyguard-ai
docker compose up -d --build
```

---

*End of Book — **THE POLICY GUARD WITH AI** by **Raj Rawat**.*
