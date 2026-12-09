import os
import json
import time
import secrets
import hashlib
from collections import defaultdict, deque
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import FastAPI, UploadFile, File, Depends, HTTPException, Request, Query, BackgroundTasks, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, JSONResponse, Response, FileResponse
from pydantic import BaseModel, EmailStr, Field, ConfigDict
from sqlalchemy import text as sql_text
from sqlalchemy.orm import Session
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from app.database import (
    init_db,
    get_db,
    purge_expired_revoked_tokens,
    User,
    PolicyDocument,
    QAHistory,
    RevokedToken,
    SecurityAuditLog,
    WebhookConfig,
    WebhookDeliveryLog,
    RemediationPlan,
    CicdToken,
)
from app.security import (
    VALID_ROLES,
    hash_password,
    verify_password,
    validate_password_strength,
    create_access_token,
    create_refresh_token,
    decode_jwt_token,
    get_current_user,
    require_roles,
    encrypt_text,
    decrypt_text,
    redact_pii,
    sanitize_filename,
    detect_and_sanitize_prompt_injection,
)
from app.parser import extract_document_data, SUPPORTED_EXTENSIONS
from app.ai_engine import (
    index_document_chunks,
    delete_document_chunks,
    analyze_policy_text,
    answer_policy_question,
    compare_two_policies,
    run_vault_nlq,
    generate_remediation_plan,
    evaluate_compliance_posture,
    _get_gemini_client,
)
from app.webhooks import (
    validate_webhook_url,
    dispatch_high_risk_webhooks,
    _deliver_single_webhook,
)
from app.pdf_report import generate_security_audit_pdf

MAX_FILE_BYTES = int(os.getenv("MAX_FILE_MB", "15")) * 1024 * 1024
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15

init_db()
limiter = Limiter(key_func=get_remote_address)
app = FastAPI(
    title="PolicyGuard AI Secure API",
    version="3.0.0",
    description="Zero-trust policy intelligence API with AES-256-GCM AAD encryption, PII redaction, and RAG Q&A.",
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, _exc: Exception):
    return JSONResponse(status_code=500, content={"detail": "Internal server error."})

raw_origins = os.getenv(
    "ALLOWED_ORIGINS",
    "http://localhost:5500,http://127.0.0.1:5500,http://localhost:8000,http://127.0.0.1:8000,http://localhost:3000,http://127.0.0.1:3000",
)
origins = [o.strip() for o in raw_origins.split(",") if o.strip()]

FORCE_HTTPS = os.getenv("FORCE_HTTPS", "false").lower() == "true"
_ANOMALY_WINDOW_SEC = 60
_ANOMALY_THRESHOLD = int(os.getenv("ANOMALY_THRESHOLD", "25"))
_ANOMALY_TRACKER: dict[str, deque[float]] = defaultdict(deque)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    if (
        FORCE_HTTPS
        and request.url.path not in {"/health", "/api/v1/health"}
        and request.headers.get("x-forwarded-proto", "").lower() == "http"
    ):
        return JSONResponse(status_code=403, content={"detail": "HTTPS is required in production."})

    ip = get_remote_address(request) or "unknown"
    now = time.time()
    bucket = _ANOMALY_TRACKER[ip]
    while bucket and now - bucket[0] > _ANOMALY_WINDOW_SEC:
        bucket.popleft()
    if len(bucket) >= _ANOMALY_THRESHOLD:
        return JSONResponse(
            status_code=429,
            content={"detail": "Anomalous request burst detected. Temporarily throttled."},
        )

    content_length = request.headers.get("content-length")
    content_type = request.headers.get("content-type", "")
    if (
        content_length
        and content_length.isdigit()
        and int(content_length) > MAX_JSON_BYTES
        and "multipart/form-data" not in content_type.lower()
    ):
        return JSONResponse(status_code=413, content={"detail": "Request payload exceeds 2 MB limit."})

    response = await call_next(request)
    if response.status_code in {401, 403, 404} and request.url.path.startswith("/api/"):
        bucket.append(now)
        if len(bucket) == 10:
            try:
                db = next(get_db())
                _log_audit(
                    db,
                    "ANOMALY_PROBE_DETECTED",
                    request,
                    status="blocked",
                    detail=f"Repeated {response.status_code} responses from {ip} on {request.url.path}",
                )
                db.close()
            except Exception:
                pass
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return response


# Register CORSMiddleware AFTER security middleware so it sits outermost and wraps all error responses
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_origin_regex=r"^(chrome-extension://.*|https://.*\.fly\.dev|http://(localhost|127\.0\.0\.1)(:\d+)?)$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-CI-Token"],
)


def _log_audit(
    db: Session,
    event_type: str,
    request: Request,
    user_id: Optional[str] = None,
    status: str = "success",
    detail: str = "",
):
    ip = get_remote_address(request) if request else "unknown"
    entry = SecurityAuditLog(
        user_id=user_id,
        event_type=event_type,
        ip_address=ip or "unknown",
        status=status,
        detail=detail[:240],
    )
    db.add(entry)
    db.commit()


def _decrypt_doc_field(payload: str, user_id: str) -> str:
    try:
        return decrypt_text(payload, aad=user_id)
    except Exception:
        return decrypt_text(payload)


# --- Request Schemas ---
class AuthRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    password: str
    full_name: str = ""


class RefreshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    refresh_token: str


class LogoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    refresh_token: Optional[str] = None


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str
    new_password: str


class RawTextScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=200)
    text: str = Field(min_length=50, max_length=500000)
    source_url: Optional[str] = None


class QARequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(min_length=2, max_length=2000)


class CompareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    doc_id_a: str
    doc_id_b: str


class NLQRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=2, max_length=1000)


class RemediationUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    item_id: str
    status: str = Field(pattern="^(pending|applied|dismissed)$")


class RoleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str = Field(pattern="^(admin|analyst|viewer)$")


class CicdTokenCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=80)
    max_risk_threshold: int = Field(default=70, ge=0, le=100)
    fail_on_high_severity: bool = True


class CicdValidateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    filename: str = Field(min_length=1, max_length=160)
    content: str = Field(min_length=30, max_length=500000)
    branch: str = Field(default="main", max_length=100)
    commit_sha: str = Field(default="", max_length=64)


class WebhookCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=80)
    target_url: str = Field(min_length=8, max_length=500)
    risk_threshold: int = Field(default=70, ge=0, le=100)
    signing_secret: Optional[str] = Field(default=None, max_length=256)


class WebhookUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Optional[str] = Field(default=None, min_length=1, max_length=80)
    risk_threshold: Optional[int] = Field(default=None, ge=0, le=100)
    is_active: Optional[bool] = None


_FAVICON_SVG = (
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' "
    "stroke='%2338bdf8' stroke-width='2'><path d='M12 2L4 5v6.09c0 5.05 3.41 9.76 "
    "8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z'/><path d='M9 12l2 2 4-4'/></svg>"
)


def _resolve_web_dir() -> Optional[Path]:
    for candidate in (
        Path(__file__).resolve().parents[2] / "web-app",
        Path(__file__).resolve().parents[1] / "web-app",
    ):
        if (candidate / "index.html").is_file():
            return candidate
    return None


WEB_APP_DIR = _resolve_web_dir()


# --- Root, Static Web App, Favicon & Health Endpoints ---
@app.get("/", include_in_schema=False)
def root_page():
    if WEB_APP_DIR:
        return FileResponse(WEB_APP_DIR / "index.html")
    return root_info()


@app.get("/api/v1/info")
def root_info():
    return {
        "service": "PolicyGuard AI Secure API",
        "version": "3.0.0",
        "docs": "/docs",
        "health": "/api/v1/health",
    }


@app.get("/styles.css", include_in_schema=False)
def web_styles():
    if WEB_APP_DIR and (WEB_APP_DIR / "styles.css").is_file():
        return FileResponse(WEB_APP_DIR / "styles.css", media_type="text/css")
    raise HTTPException(status_code=404, detail="Not found")


@app.get("/app.js", include_in_schema=False)
def web_script():
    if WEB_APP_DIR and (WEB_APP_DIR / "app.js").is_file():
        return FileResponse(WEB_APP_DIR / "app.js", media_type="application/javascript")
    raise HTTPException(status_code=404, detail="Not found")


@app.get("/icon.png", include_in_schema=False)
def web_icon():
    if WEB_APP_DIR and (WEB_APP_DIR / "icon.png").is_file():
        return FileResponse(WEB_APP_DIR / "icon.png", media_type="image/png")
    raise HTTPException(status_code=404, detail="Not found")


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    if WEB_APP_DIR and (WEB_APP_DIR / "icon.png").is_file():
        return FileResponse(WEB_APP_DIR / "icon.png", media_type="image/png")
    return Response(content=_FAVICON_SVG, media_type="image/svg+xml")


@app.get("/health")
@app.get("/api/v1/health")
def health_check(db: Session = Depends(get_db)):
    db_ok = True
    try:
        db.execute(sql_text("SELECT 1"))
    except Exception:
        db_ok = False

    return {
        "status": "healthy" if db_ok else "degraded",
        "database": "connected" if db_ok else "error",
        "version": "3.0.0",
        "ai_mode": "gemini" if _get_gemini_client() else "local_heuristic",
        "supported_formats": sorted(SUPPORTED_EXTENSIONS),
        "security_layers": [
            "AES-256-GCM (AAD Tenant-Bound)",
            "Pre-LLM Luhn & Pattern PII Redaction",
            "Strict JWT + ChromaDB Tenant Isolation",
            "Bcrypt Salted Auth + Brute-Force Lockout",
            "Rate Limiting + Magic-Byte Upload Verification",
        ],
    }


# --- Auth Endpoints ---
@app.post("/api/v1/auth/register")
@limiter.limit("10/minute")
def register(request: Request, body: AuthRequest, db: Session = Depends(get_db)):
    ok, msg = validate_password_strength(body.password)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)

    normalized_email = body.email.strip().lower()
    if db.query(User).filter(User.email == normalized_email).first():
        raise HTTPException(status_code=400, detail="Email already registered.")

    has_admin = db.query(User).filter(User.role == "admin").first() is not None
    assigned_role = "analyst" if has_admin else "admin"

    user = User(
        email=normalized_email,
        full_name=body.full_name.strip()[:80],
        role=assigned_role,
        password_hash=hash_password(body.password),
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    _log_audit(db, "AUTH_REGISTER", request, user_id=user.id, detail=f"Account created (role={user.role})")
    access = create_access_token(user.id, user.email, user.token_version, role=user.role)
    refresh = create_refresh_token(user.id, user.email, user.token_version, role=user.role)
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "bearer",
        "user": {"id": user.id, "email": user.email, "full_name": user.full_name, "role": user.role},
    }


@app.post("/api/v1/auth/login")
@limiter.limit("15/minute")
def login(request: Request, body: AuthRequest, db: Session = Depends(get_db)):
    normalized_email = body.email.strip().lower()
    user = db.query(User).filter(User.email == normalized_email).first()

    if user and user.locked_until:
        locked_until = user.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > datetime.now(timezone.utc):
            _log_audit(db, "AUTH_LOCKED", request, user_id=user.id, status="blocked", detail="Account temporarily locked")
            raise HTTPException(
                status_code=429,
                detail="Account temporarily locked due to repeated failed login attempts. Try again later.",
            )
        user.locked_until = None
        user.failed_login_attempts = 0
        db.commit()

    if not user or not verify_password(body.password, user.password_hash):
        if user:
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= MAX_FAILED_LOGINS:
                user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=LOCKOUT_MINUTES)
            db.commit()
            _log_audit(db, "AUTH_LOGIN_FAILED", request, user_id=user.id, status="failed", detail="Invalid credentials")
        else:
            _log_audit(db, "AUTH_LOGIN_FAILED", request, status="failed", detail=f"Unknown email {normalized_email}")
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()

    _log_audit(db, "AUTH_LOGIN", request, user_id=user.id, detail=f"Successful sign-in (role={user.role})")
    access = create_access_token(user.id, user.email, user.token_version, role=user.role)
    refresh = create_refresh_token(user.id, user.email, user.token_version, role=user.role)
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "bearer",
        "user": {"id": user.id, "email": user.email, "full_name": user.full_name, "role": user.role},
    }


@app.post("/api/v1/auth/refresh")
@limiter.limit("30/minute")
def refresh_tokens(request: Request, body: RefreshRequest, db: Session = Depends(get_db)):
    payload = decode_jwt_token(body.refresh_token, expected_type="refresh")
    jti = payload.get("jti")
    if jti and db.query(RevokedToken).filter(RevokedToken.jti == jti).first():
        raise HTTPException(status_code=401, detail="Refresh token already used or revoked.")

    user = db.query(User).filter(User.id == payload["sub"]).first()
    if not user or not user.is_active or payload.get("tv") != user.token_version:
        raise HTTPException(status_code=401, detail="Session is no longer valid.")

    if jti:
        exp_ts = payload.get("exp")
        exp_dt = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.now(timezone.utc)
        db.add(RevokedToken(jti=jti, expires_at=exp_dt))
        db.commit()

    access = create_access_token(user.id, user.email, user.token_version, role=user.role)
    refresh = create_refresh_token(user.id, user.email, user.token_version, role=user.role)
    return {"access_token": access, "refresh_token": refresh, "token_type": "bearer"}


@app.post("/api/v1/auth/logout")
def logout(
    request: Request,
    body: Optional[LogoutRequest] = None,
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if user.get("jti"):
        exp_dt = datetime.fromtimestamp(user["exp"], tz=timezone.utc) if user.get("exp") else datetime.now(timezone.utc)
        if not db.query(RevokedToken).filter(RevokedToken.jti == user["jti"]).first():
            db.add(RevokedToken(jti=user["jti"], expires_at=exp_dt))

    if body and body.refresh_token:
        try:
            rp = decode_jwt_token(body.refresh_token, expected_type="refresh")
            if rp.get("jti") and not db.query(RevokedToken).filter(RevokedToken.jti == rp["jti"]).first():
                r_exp = datetime.fromtimestamp(rp["exp"], tz=timezone.utc)
                db.add(RevokedToken(jti=rp["jti"], expires_at=r_exp))
        except HTTPException:
            pass

    db.commit()
    purge_expired_revoked_tokens(db)
    _log_audit(db, "AUTH_LOGOUT", request, user_id=user["user_id"], detail="Session token revoked")
    return {"status": "logged_out"}


@app.post("/api/v1/auth/change-password")
@limiter.limit("10/hour")
def change_password(
    request: Request,
    body: ChangePasswordRequest,
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    db_user = db.query(User).filter(User.id == user["user_id"]).first()
    if not db_user or not verify_password(body.current_password, db_user.password_hash):
        _log_audit(db, "AUTH_PW_CHANGE_FAILED", request, user_id=user["user_id"], status="failed", detail="Current password mismatch")
        raise HTTPException(status_code=401, detail="Current password is incorrect.")

    if body.current_password == body.new_password:
        raise HTTPException(status_code=400, detail="New password must differ from current password.")

    ok, msg = validate_password_strength(body.new_password)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)

    db_user.password_hash = hash_password(body.new_password)
    db_user.token_version += 1
    db.commit()
    _log_audit(db, "AUTH_PASSWORD_CHANGE", request, user_id=user["user_id"], detail="Password updated & prior sessions revoked")

    access = create_access_token(db_user.id, db_user.email, db_user.token_version, role=db_user.role)
    refresh = create_refresh_token(db_user.id, db_user.email, db_user.token_version, role=db_user.role)
    return {
        "status": "password_updated",
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "bearer",
    }


@app.post("/api/v1/auth/logout-all")
def logout_all_sessions(
    request: Request,
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    db_user = db.query(User).filter(User.id == user["user_id"]).first()
    if db_user:
        db_user.token_version += 1
        db.commit()
    _log_audit(db, "AUTH_LOGOUT_ALL", request, user_id=user["user_id"], detail="All active sessions invalidated")
    return {"status": "all_sessions_revoked"}


@app.get("/api/v1/auth/me")
def get_me(user: dict = Depends(get_current_user)):
    return {
        "user_id": user["user_id"],
        "email": user["email"],
        "full_name": user.get("full_name", ""),
        "role": user.get("role", "analyst"),
    }


# --- Document Upload & Webpage Scan (RBAC: admin / analyst) ---
@app.post("/api/v1/documents/upload")
@limiter.limit("25/hour")
async def upload_document(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    user: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    safe_name = sanitize_filename(file.filename)
    content = await file.read()
    if len(content) > MAX_FILE_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 15 MB limit.")

    try:
        parsed = extract_document_data(safe_name, content)
    except ValueError as e:
        _log_audit(db, "DOC_UPLOAD_REJECTED", request, user_id=user["user_id"], status="rejected", detail=str(e))
        raise HTTPException(status_code=400, detail=str(e))

    raw_text = parsed["text"]
    if len(raw_text.strip()) < 30:
        raise HTTPException(status_code=400, detail="Document contains insufficient readable text.")

    redacted_text, pii_count, pii_breakdown = redact_pii(raw_text)
    analysis = analyze_policy_text(redacted_text)
    sha256_hash = hashlib.sha256(content).hexdigest()

    doc = PolicyDocument(
        user_id=user["user_id"],
        filename=safe_name,
        file_type=parsed["ext"],
        file_size_bytes=len(content),
        sha256_hash=sha256_hash,
        word_count=parsed["word_count"],
        page_count=parsed["page_count"],
        category=analysis["category"],
        risk_score=analysis["risk_score"],
        risk_level=analysis["risk_level"],
        analysis_mode=analysis.get("analysis_mode", "gemini"),
        pii_redacted_count=pii_count,
        pii_breakdown_json=json.dumps(pii_breakdown),
        encrypted_text=encrypt_text(redacted_text, aad=user["user_id"]),
        encrypted_analysis_json=encrypt_text(json.dumps(analysis), aad=user["user_id"]),
    )
    db.add(doc)
    db.commit()
    db.refresh(doc)

    chunks_indexed = index_document_chunks(user["user_id"], doc.id, redacted_text)
    _log_audit(
        db,
        "DOC_UPLOAD",
        request,
        user_id=user["user_id"],
        detail=f"Uploaded {safe_name} (risk={doc.risk_score}, pii={pii_count})",
    )

    matching_hooks = (
        db.query(WebhookConfig)
        .filter(
            WebhookConfig.user_id == user["user_id"],
            WebhookConfig.is_active == True,  # noqa: E712
            WebhookConfig.risk_threshold <= doc.risk_score,
        )
        .count()
    )
    if matching_hooks:
        background_tasks.add_task(
            dispatch_high_risk_webhooks,
            user["user_id"],
            doc.id,
            doc.filename,
            doc.category,
            doc.risk_score,
            doc.risk_level,
            pii_count,
            analysis,
        )

    return {
        "document_id": doc.id,
        "filename": doc.filename,
        "file_type": doc.file_type,
        "file_size_bytes": doc.file_size_bytes,
        "sha256_hash": doc.sha256_hash,
        "word_count": doc.word_count,
        "page_count": doc.page_count,
        "pii_redacted": pii_count,
        "pii_breakdown": pii_breakdown,
        "chunks_indexed": chunks_indexed,
        "webhooks_triggered": matching_hooks,
        "created_at": doc.created_at.isoformat(),
        "analysis": analysis,
    }


@app.post("/api/v1/documents/scan-text")
@limiter.limit("40/hour")
def scan_webpage_text(
    request: Request,
    background_tasks: BackgroundTasks,
    body: RawTextScanRequest,
    user: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Used by the Chrome Extension, Web Paste Scanner, and Mobile Share Sheet."""
    safe_title = sanitize_filename(body.title)[:120]
    raw_text = body.text.strip()
    if len(raw_text) < 50:
        raise HTTPException(status_code=400, detail="Text too short to analyze (minimum 50 characters).")

    redacted_text, pii_count, pii_breakdown = redact_pii(raw_text)
    analysis = analyze_policy_text(redacted_text)
    sha256_hash = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    word_count = len(raw_text.split())

    doc = PolicyDocument(
        user_id=user["user_id"],
        filename=safe_title,
        file_type="webpage",
        file_size_bytes=len(raw_text.encode("utf-8")),
        sha256_hash=sha256_hash,
        word_count=word_count,
        page_count=max(1, word_count // 350),
        category=analysis["category"],
        risk_score=analysis["risk_score"],
        risk_level=analysis["risk_level"],
        analysis_mode=analysis.get("analysis_mode", "gemini"),
        pii_redacted_count=pii_count,
        pii_breakdown_json=json.dumps(pii_breakdown),
        encrypted_text=encrypt_text(redacted_text, aad=user["user_id"]),
        encrypted_analysis_json=encrypt_text(json.dumps(analysis), aad=user["user_id"]),
    )
    db.add(doc)
    db.commit()
    db.refresh(doc)

    chunks_indexed = index_document_chunks(user["user_id"], doc.id, redacted_text)
    _log_audit(
        db,
        "WEBPAGE_SCAN",
        request,
        user_id=user["user_id"],
        detail=f"Scanned '{safe_title}' (risk={doc.risk_score}, pii={pii_count})",
    )

    matching_hooks = (
        db.query(WebhookConfig)
        .filter(
            WebhookConfig.user_id == user["user_id"],
            WebhookConfig.is_active == True,  # noqa: E712
            WebhookConfig.risk_threshold <= doc.risk_score,
        )
        .count()
    )
    if matching_hooks:
        background_tasks.add_task(
            dispatch_high_risk_webhooks,
            user["user_id"],
            doc.id,
            doc.filename,
            doc.category,
            doc.risk_score,
            doc.risk_level,
            pii_count,
            analysis,
        )

    return {
        "document_id": doc.id,
        "filename": doc.filename,
        "file_type": doc.file_type,
        "word_count": doc.word_count,
        "pii_redacted": pii_count,
        "pii_breakdown": pii_breakdown,
        "chunks_indexed": chunks_indexed,
        "webhooks_triggered": matching_hooks,
        "created_at": doc.created_at.isoformat(),
        "analysis": analysis,
    }


# --- Document Listing, Detail, Export, Q&A, Compare & Delete ---
@app.get("/api/v1/documents")
def list_documents(
    q: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(PolicyDocument).filter(PolicyDocument.user_id == user["user_id"])
    if category and category != "All":
        query = query.filter(PolicyDocument.category == category)
    if risk_level and risk_level != "All":
        query = query.filter(PolicyDocument.risk_level == risk_level)

    docs = query.order_by(PolicyDocument.created_at.desc()).all()
    results = []
    search_lower = q.strip().lower() if q else ""
    for d in docs:
        analysis = json.loads(_decrypt_doc_field(d.encrypted_analysis_json, user["user_id"]))
        if search_lower:
            haystack = f"{d.filename} {d.category} {analysis.get('executive_summary', '')}".lower()
            if search_lower not in haystack:
                continue
        results.append(
            {
                "document_id": d.id,
                "filename": d.filename,
                "file_type": d.file_type,
                "file_size_bytes": d.file_size_bytes,
                "sha256_hash": d.sha256_hash,
                "word_count": d.word_count,
                "page_count": d.page_count,
                "category": d.category,
                "risk_score": d.risk_score,
                "risk_level": d.risk_level,
                "analysis_mode": d.analysis_mode,
                "pii_redacted": d.pii_redacted_count,
                "pii_breakdown": json.loads(d.pii_breakdown_json or "{}"),
                "created_at": d.created_at.isoformat(),
                "analysis": analysis,
            }
        )
    return results


@app.get("/api/v1/documents/{doc_id}")
def get_document_detail(
    doc_id: str,
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = db.query(PolicyDocument).filter(
        PolicyDocument.id == doc_id, PolicyDocument.user_id == user["user_id"]
    ).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")

    redacted_text = _decrypt_doc_field(doc.encrypted_text, user["user_id"])
    analysis = json.loads(_decrypt_doc_field(doc.encrypted_analysis_json, user["user_id"]))
    history_rows = (
        db.query(QAHistory)
        .filter(QAHistory.doc_id == doc_id, QAHistory.user_id == user["user_id"])
        .order_by(QAHistory.created_at.asc())
        .all()
    )
    qa_history = [
        {
            "id": h.id,
            "question": _decrypt_doc_field(h.encrypted_question, user["user_id"]),
            "answer": _decrypt_doc_field(h.encrypted_answer, user["user_id"]),
            "citations": json.loads(h.citations_json or "[]"),
            "created_at": h.created_at.isoformat(),
        }
        for h in history_rows
    ]

    return {
        "document_id": doc.id,
        "filename": doc.filename,
        "file_type": doc.file_type,
        "file_size_bytes": doc.file_size_bytes,
        "sha256_hash": doc.sha256_hash,
        "word_count": doc.word_count,
        "page_count": doc.page_count,
        "category": doc.category,
        "risk_score": doc.risk_score,
        "risk_level": doc.risk_level,
        "analysis_mode": doc.analysis_mode,
        "pii_redacted": doc.pii_redacted_count,
        "pii_breakdown": json.loads(doc.pii_breakdown_json or "{}"),
        "created_at": doc.created_at.isoformat(),
        "redacted_text_preview": redacted_text[:12000],
        "analysis": analysis,
        "qa_history": qa_history,
    }


@app.get("/api/v1/documents/{doc_id}/export")
def export_document_report(
    request: Request,
    doc_id: str,
    format: str = Query(default="markdown", pattern="^(markdown|json)$"),
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = db.query(PolicyDocument).filter(
        PolicyDocument.id == doc_id, PolicyDocument.user_id == user["user_id"]
    ).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")

    analysis = json.loads(_decrypt_doc_field(doc.encrypted_analysis_json, user["user_id"]))
    _log_audit(db, "DOC_EXPORT", request, user_id=user["user_id"], detail=f"Exported {doc.filename} ({format})")

    if format == "json":
        return {
            "report_generated_at": datetime.now(timezone.utc).isoformat(),
            "document_id": doc.id,
            "filename": doc.filename,
            "sha256_hash": doc.sha256_hash,
            "pii_redacted": doc.pii_redacted_count,
            "analysis": analysis,
        }

    flags_md = "\n".join(
        f"- **[{f['severity']}] {f['clause_summary']}**: {f['explanation']} _(Recommendation: {f.get('recommendation', 'Review carefully')})_"
        for f in analysis.get("red_flags", [])
    ) or "- None detected."
    obligations_md = "\n".join(f"- {o}" for o in analysis.get("key_obligations", [])) or "- None listed."
    deadlines_md = "\n".join(f"- {d}" for d in analysis.get("important_deadlines", [])) or "- None listed."

    md = f"""# PolicyGuard AI — Security & Compliance Audit Report

- **Document:** {doc.filename} (`{doc.file_type}`)
- **Category:** {analysis.get('category')}
- **Risk Score:** {analysis.get('risk_score')}/100 ({analysis.get('risk_level')})
- **PII Scrubbed:** {doc.pii_redacted_count} items
- **SHA-256 Integrity:** `{doc.sha256_hash}`
- **Analyzed At:** {doc.created_at.isoformat()}

## Executive Summary
{analysis.get('executive_summary', '')}

## Data Sharing Practices
{analysis.get('data_sharing_practices', '')}

## Red Flags
{flags_md}

## Key Obligations
{obligations_md}

## Important Deadlines
{deadlines_md}
"""
    return PlainTextResponse(content=md, media_type="text/markdown")


@app.post("/api/v1/documents/{doc_id}/qa")
@limiter.limit("60/hour")
def ask_document(
    request: Request,
    doc_id: str,
    body: QARequest,
    user: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    doc = db.query(PolicyDocument).filter(
        PolicyDocument.id == doc_id, PolicyDocument.user_id == user["user_id"]
    ).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")

    redacted_q, _, _ = redact_pii(body.question)
    sanitized_q, inj_hits = detect_and_sanitize_prompt_injection(redacted_q)
    if inj_hits:
        _log_audit(
            db,
            "PROMPT_INJECTION_NEUTRALIZED",
            request,
            user_id=user["user_id"],
            status="blocked",
            detail=f"Neutralized {len(inj_hits)} injection pattern(s) in Q&A",
        )
    decrypted_text = _decrypt_doc_field(doc.encrypted_text, user["user_id"])
    result = answer_policy_question(
        user["user_id"], doc_id, sanitized_q, fallback_text=decrypted_text
    )

    qa_row = QAHistory(
        user_id=user["user_id"],
        doc_id=doc_id,
        encrypted_question=encrypt_text(sanitized_q, aad=user["user_id"]),
        encrypted_answer=encrypt_text(result["answer"], aad=user["user_id"]),
        citations_json=json.dumps(result.get("citations", [])),
    )
    db.add(qa_row)
    db.commit()

    _log_audit(db, "DOC_QA", request, user_id=user["user_id"], detail=f"RAG query on {doc.filename}")
    return result


@app.post("/api/v1/documents/compare")
@limiter.limit("30/hour")
def compare_policies(
    request: Request,
    body: CompareRequest,
    user: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    if body.doc_id_a == body.doc_id_b:
        raise HTTPException(status_code=400, detail="Select two different documents to compare.")

    doc_a = db.query(PolicyDocument).filter(
        PolicyDocument.id == body.doc_id_a, PolicyDocument.user_id == user["user_id"]
    ).first()
    doc_b = db.query(PolicyDocument).filter(
        PolicyDocument.id == body.doc_id_b, PolicyDocument.user_id == user["user_id"]
    ).first()
    if not doc_a or not doc_b:
        raise HTTPException(status_code=404, detail="One or both documents not found.")

    text_a = _decrypt_doc_field(doc_a.encrypted_text, user["user_id"])
    text_b = _decrypt_doc_field(doc_b.encrypted_text, user["user_id"])
    comparison = compare_two_policies(text_a, text_b, name_a=doc_a.filename, name_b=doc_b.filename)

    _log_audit(
        db,
        "DOC_COMPARE",
        request,
        user_id=user["user_id"],
        detail=f"Compared {doc_a.filename} vs {doc_b.filename}",
    )
    return {
        "doc_a": {"document_id": doc_a.id, "filename": doc_a.filename, "risk_score": doc_a.risk_score},
        "doc_b": {"document_id": doc_b.id, "filename": doc_b.filename, "risk_score": doc_b.risk_score},
        "comparison": comparison,
    }


@app.delete("/api/v1/documents/{doc_id}")
def delete_document(
    request: Request,
    doc_id: str,
    user: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Right-to-be-forgotten: purges encrypted DB record, Q&A history, remediation plans, AND vector embeddings."""
    doc = db.query(PolicyDocument).filter(
        PolicyDocument.id == doc_id, PolicyDocument.user_id == user["user_id"]
    ).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")

    filename = doc.filename
    delete_document_chunks(doc_id)
    db.query(QAHistory).filter(QAHistory.doc_id == doc_id, QAHistory.user_id == user["user_id"]).delete()
    db.query(RemediationPlan).filter(RemediationPlan.doc_id == doc_id, RemediationPlan.user_id == user["user_id"]).delete()
    db.delete(doc)
    db.commit()

    _log_audit(db, "DOC_PURGE", request, user_id=user["user_id"], detail=f"Right-to-be-forgotten purge: {filename}")
    return {"status": "deleted", "document_id": doc_id}


# --- Natural Language Query (NLQ) Across Vault ---
@app.post("/api/v1/nlq/query")
@limiter.limit("60/hour")
def nlq_vault_search(
    request: Request,
    body: NLQRequest,
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    redacted_q, _, _ = redact_pii(body.query)
    sanitized_q, inj_hits = detect_and_sanitize_prompt_injection(redacted_q)
    if inj_hits:
        _log_audit(
            db,
            "PROMPT_INJECTION_NEUTRALIZED",
            request,
            user_id=user["user_id"],
            status="blocked",
            detail=f"Neutralized {len(inj_hits)} injection pattern(s) in NLQ",
        )
    docs = (
        db.query(PolicyDocument)
        .filter(PolicyDocument.user_id == user["user_id"])
        .order_by(PolicyDocument.created_at.desc())
        .all()
    )
    docs_with_analysis = [
        {
            "document_id": d.id,
            "filename": d.filename,
            "category": d.category,
            "risk_score": d.risk_score,
            "risk_level": d.risk_level,
            "analysis": json.loads(_decrypt_doc_field(d.encrypted_analysis_json, user["user_id"])),
        }
        for d in docs
    ]
    result = run_vault_nlq(user["user_id"], sanitized_q, docs_with_analysis)
    _log_audit(db, "NLQ_QUERY", request, user_id=user["user_id"], detail=f"NLQ: {sanitized_q[:80]}")
    return result


# --- Automated Remediation Workflows ---
def _build_and_save_remediation(doc: PolicyDocument, user_id: str, db: Session) -> dict:
    analysis = json.loads(_decrypt_doc_field(doc.encrypted_analysis_json, user_id))
    redacted_text = _decrypt_doc_field(doc.encrypted_text, user_id)
    plan_data = generate_remediation_plan(doc.filename, analysis, redacted_text)

    existing = db.query(RemediationPlan).filter(
        RemediationPlan.doc_id == doc.id, RemediationPlan.user_id == user_id
    ).first()
    if existing:
        db.delete(existing)
        db.commit()

    plan_row = RemediationPlan(
        user_id=user_id,
        doc_id=doc.id,
        original_risk_score=doc.risk_score,
        projected_risk_score=doc.risk_score,
        encrypted_plan_json=encrypt_text(json.dumps(plan_data), aad=user_id),
    )
    db.add(plan_row)
    db.commit()
    db.refresh(plan_row)
    return {
        "remediation_id": plan_row.id,
        "doc_id": doc.id,
        "original_risk_score": plan_row.original_risk_score,
        "projected_risk_score": plan_row.projected_risk_score,
        "plan": plan_data,
        "updated_at": plan_row.updated_at.isoformat(),
    }


@app.get("/api/v1/documents/{doc_id}/remediation")
def get_document_remediation(
    doc_id: str,
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = db.query(PolicyDocument).filter(
        PolicyDocument.id == doc_id, PolicyDocument.user_id == user["user_id"]
    ).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")

    plan_row = db.query(RemediationPlan).filter(
        RemediationPlan.doc_id == doc_id, RemediationPlan.user_id == user["user_id"]
    ).first()
    if not plan_row:
        return _build_and_save_remediation(doc, user["user_id"], db)

    return {
        "remediation_id": plan_row.id,
        "doc_id": doc.id,
        "original_risk_score": plan_row.original_risk_score,
        "projected_risk_score": plan_row.projected_risk_score,
        "plan": json.loads(_decrypt_doc_field(plan_row.encrypted_plan_json, user["user_id"])),
        "updated_at": plan_row.updated_at.isoformat(),
    }


@app.post("/api/v1/documents/{doc_id}/remediate")
@limiter.limit("30/hour")
def generate_document_remediation(
    request: Request,
    doc_id: str,
    user: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    doc = db.query(PolicyDocument).filter(
        PolicyDocument.id == doc_id, PolicyDocument.user_id == user["user_id"]
    ).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")

    res = _build_and_save_remediation(doc, user["user_id"], db)
    _log_audit(db, "REMEDIATION_GENERATED", request, user_id=user["user_id"], detail=f"Generated remediation for {doc.filename}")
    return res


@app.patch("/api/v1/remediations/{rem_id}")
def update_remediation_status(
    request: Request,
    rem_id: str,
    body: RemediationUpdateRequest,
    user: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    plan_row = db.query(RemediationPlan).filter(
        RemediationPlan.id == rem_id, RemediationPlan.user_id == user["user_id"]
    ).first()
    if not plan_row:
        raise HTTPException(status_code=404, detail="Remediation plan not found.")

    plan_data = json.loads(_decrypt_doc_field(plan_row.encrypted_plan_json, user["user_id"]))
    found = False
    applied_reduction = 0
    for item in plan_data.get("items", []):
        if item.get("id") == body.item_id:
            item["status"] = body.status
            found = True
        if item.get("status") == "applied":
            applied_reduction += int(item.get("impact_points", 10))

    if not found:
        raise HTTPException(status_code=404, detail="Remediation item not found.")

    plan_row.projected_risk_score = max(5, plan_row.original_risk_score - applied_reduction)
    plan_row.encrypted_plan_json = encrypt_text(json.dumps(plan_data), aad=user["user_id"])
    plan_row.updated_at = datetime.now(timezone.utc)
    db.commit()

    _log_audit(db, "REMEDIATION_UPDATED", request, user_id=user["user_id"], detail=f"{body.item_id} -> {body.status} (projected risk={plan_row.projected_risk_score})")
    return {
        "remediation_id": plan_row.id,
        "original_risk_score": plan_row.original_risk_score,
        "projected_risk_score": plan_row.projected_risk_score,
        "plan": plan_data,
    }


# --- Dedicated Compliance Views (SOC 2, GDPR, CCPA, ISO 27001) ---
@app.get("/api/v1/compliance/overview")
def compliance_overview(
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    docs = (
        db.query(PolicyDocument)
        .filter(PolicyDocument.user_id == user["user_id"])
        .order_by(PolicyDocument.created_at.desc())
        .all()
    )
    docs_with_analysis = [
        {
            "document_id": d.id,
            "filename": d.filename,
            "category": d.category,
            "risk_score": d.risk_score,
            "risk_level": d.risk_level,
            "analysis": json.loads(_decrypt_doc_field(d.encrypted_analysis_json, user["user_id"])),
        }
        for d in docs
    ]
    return evaluate_compliance_posture(docs_with_analysis)


# --- CI/CD Pipeline Hooks for Real-Time Security Validation ---
@app.get("/api/v1/cicd/tokens")
def list_cicd_tokens(
    user: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(CicdToken)
        .filter(CicdToken.user_id == user["user_id"])
        .order_by(CicdToken.created_at.desc())
        .all()
    )
    return [
        {
            "id": r.id,
            "name": r.name,
            "token_prefix": r.token_prefix,
            "max_risk_threshold": r.max_risk_threshold,
            "fail_on_high_severity": r.fail_on_high_severity,
            "is_active": r.is_active,
            "last_used_at": r.last_used_at.isoformat() if r.last_used_at else None,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@app.post("/api/v1/cicd/tokens")
@limiter.limit("20/hour")
def create_cicd_token(
    request: Request,
    body: CicdTokenCreateRequest,
    user: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    raw_token = f"pgci_{secrets.token_hex(24)}"
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    row = CicdToken(
        user_id=user["user_id"],
        name=body.name.strip(),
        token_hash=token_hash,
        token_prefix=raw_token[:12] + "...",
        max_risk_threshold=body.max_risk_threshold,
        fail_on_high_severity=body.fail_on_high_severity,
        is_active=True,
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    _log_audit(db, "CICD_TOKEN_CREATED", request, user_id=user["user_id"], detail=f"Created CI/CD token '{row.name}' (max_risk={row.max_risk_threshold})")
    return {
        "token_meta": {
            "id": row.id,
            "name": row.name,
            "token_prefix": row.token_prefix,
            "max_risk_threshold": row.max_risk_threshold,
            "fail_on_high_severity": row.fail_on_high_severity,
            "is_active": row.is_active,
            "created_at": row.created_at.isoformat(),
        },
        "ci_token": raw_token,
    }


@app.delete("/api/v1/cicd/tokens/{token_id}")
def delete_cicd_token(
    request: Request,
    token_id: str,
    user: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    row = db.query(CicdToken).filter(CicdToken.id == token_id, CicdToken.user_id == user["user_id"]).first()
    if not row:
        raise HTTPException(status_code=404, detail="CI/CD token not found.")
    name = row.name
    db.delete(row)
    db.commit()
    _log_audit(db, "CICD_TOKEN_REVOKED", request, user_id=user["user_id"], detail=f"Revoked CI/CD token '{name}'")
    return {"status": "deleted", "token_id": token_id}


@app.post("/api/v1/cicd/validate")
@limiter.limit("120/hour")
def cicd_validate_policy(
    request: Request,
    background_tasks: BackgroundTasks,
    body: CicdValidateRequest,
    x_ci_token: Optional[str] = Header(default=None, alias="X-CI-Token"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
    db: Session = Depends(get_db),
):
    """CI/CD pipeline hook: validates policy diffs/files in real time using X-CI-Token or Bearer JWT."""
    owner_user_id = None
    max_threshold = 70
    fail_on_high = True
    gate_source = "jwt"

    if x_ci_token:
        thash = hashlib.sha256(x_ci_token.strip().encode("utf-8")).hexdigest()
        ci_row = db.query(CicdToken).filter(CicdToken.token_hash == thash, CicdToken.is_active == True).first()  # noqa: E712
        if not ci_row:
            raise HTTPException(status_code=401, detail="Invalid or inactive X-CI-Token.")
        ci_row.last_used_at = datetime.now(timezone.utc)
        db.commit()
        owner_user_id = ci_row.user_id
        max_threshold = ci_row.max_risk_threshold
        fail_on_high = ci_row.fail_on_high_severity
        gate_source = f"ci:{ci_row.name}"
    elif authorization and authorization.lower().startswith("bearer "):
        token_str = authorization.split(" ", 1)[1].strip()
        payload = decode_jwt_token(token_str, expected_type="access")
        u = db.query(User).filter(User.id == payload["sub"]).first()
        if not u or not u.is_active or u.role not in {"admin", "analyst"}:
            raise HTTPException(status_code=403, detail="Insufficient permissions for CI/CD gate.")
        owner_user_id = u.id
    else:
        raise HTTPException(status_code=401, detail="Provide X-CI-Token or Bearer Authorization header.")

    safe_name = sanitize_filename(body.filename)
    redacted_text, pii_count, pii_breakdown = redact_pii(body.content)
    analysis = analyze_policy_text(redacted_text)
    flags = analysis.get("red_flags", [])
    high_flags = [f for f in flags if f.get("severity") == "High"]

    blocked = (analysis["risk_score"] >= max_threshold) or (fail_on_high and len(high_flags) > 0)
    gate_status = "FAIL" if blocked else "PASS"

    _log_audit(
        db,
        "CICD_VALIDATION_BLOCK" if blocked else "CICD_VALIDATION_PASS",
        request,
        user_id=owner_user_id,
        status="failed" if blocked else "success",
        detail=f"{gate_source} [{body.branch}] {safe_name}: {gate_status} (risk={analysis['risk_score']}, high_flags={len(high_flags)})",
    )

    if blocked:
        background_tasks.add_task(
            dispatch_high_risk_webhooks,
            owner_user_id,
            f"cicd:{safe_name}",
            f"[CI/CD:{body.branch}] {safe_name}",
            analysis["category"],
            analysis["risk_score"],
            analysis["risk_level"],
            pii_count,
            analysis,
        )

    remediation = generate_remediation_plan(safe_name, analysis, redacted_text) if blocked else None
    return {
        "gate_status": gate_status,
        "exit_code": 1 if blocked else 0,
        "filename": safe_name,
        "branch": body.branch,
        "commit_sha": body.commit_sha,
        "threshold": max_threshold,
        "category": analysis["category"],
        "risk_score": analysis["risk_score"],
        "risk_level": analysis["risk_level"],
        "pii_redacted": pii_count,
        "pii_breakdown": pii_breakdown,
        "blocking_flags": high_flags if fail_on_high else flags,
        "remediation_preview": remediation["items"][:3] if remediation else [],
    }


# --- Admin RBAC Role Management ---
@app.get("/api/v1/admin/users")
def admin_list_users(
    user: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    users = db.query(User).order_by(User.created_at.asc()).all()
    return [
        {
            "id": u.id,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.role,
            "is_active": u.is_active,
            "is_self": u.id == user["user_id"],
            "created_at": u.created_at.isoformat(),
        }
        for u in users
    ]


@app.patch("/api/v1/admin/users/{target_user_id}/role")
def admin_update_user_role(
    request: Request,
    target_user_id: str,
    body: RoleUpdateRequest,
    user: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    if body.role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail="Invalid role.")
    target = db.query(User).filter(User.id == target_user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")

    if target.role == "admin" and body.role != "admin":
        admin_count = db.query(User).filter(User.role == "admin", User.is_active == True).count()  # noqa: E712
        if admin_count <= 1:
            raise HTTPException(status_code=400, detail="Cannot demote the last active admin.")

    old_role = target.role
    target.role = body.role
    target.token_version += 1
    db.commit()

    _log_audit(
        db,
        "RBAC_ROLE_UPDATED",
        request,
        user_id=user["user_id"],
        detail=f"Changed {target.email} role: {old_role} -> {body.role}",
    )
    return {"id": target.id, "email": target.email, "role": target.role}


# --- Security & Portfolio Analytics ---
@app.get("/api/v1/security/overview")
def security_overview(
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    docs = db.query(PolicyDocument).filter(PolicyDocument.user_id == user["user_id"]).all()
    total_docs = len(docs)
    avg_risk = round(sum(d.risk_score for d in docs) / total_docs, 1) if total_docs else 0
    high_risk = sum(1 for d in docs if d.risk_score >= 70)
    med_risk = sum(1 for d in docs if 40 <= d.risk_score < 70)
    low_risk = sum(1 for d in docs if d.risk_score < 40)
    total_pii = sum(d.pii_redacted_count for d in docs)

    pii_totals: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    for d in docs:
        category_counts[d.category] = category_counts.get(d.category, 0) + 1
        try:
            bd = json.loads(d.pii_breakdown_json or "{}")
            for k, v in bd.items():
                pii_totals[k] = pii_totals.get(k, 0) + v
        except Exception:
            pass

    logs = (
        db.query(SecurityAuditLog)
        .filter(SecurityAuditLog.user_id == user["user_id"])
        .order_by(SecurityAuditLog.created_at.desc())
        .limit(25)
        .all()
    )

    return {
        "metrics": {
            "total_documents": total_docs,
            "average_risk_score": avg_risk,
            "high_risk_count": high_risk,
            "medium_risk_count": med_risk,
            "low_risk_count": low_risk,
            "total_pii_redacted": total_pii,
            "pii_breakdown": pii_totals,
            "category_distribution": category_counts,
        },
        "defense_layers": [
            {"name": "AES-256-GCM Encryption at Rest", "status": "Active", "detail": "Per-tenant AAD binding enabled"},
            {"name": "Pre-LLM PII & Secret Redaction", "status": "Active", "detail": "Luhn CC + Email/Phone/SSN/API-Key scrubbing"},
            {"name": "Strict Tenant Isolation", "status": "Active", "detail": "JWT sub + ChromaDB user_id metadata filtering"},
            {"name": "Auth & Session Hardening", "status": "Active", "detail": "Bcrypt (12 rounds) + Refresh Rotation + Brute-force Lockout"},
            {"name": "Upload & API Defense", "status": "Active", "detail": "15 MB cap, Magic-Byte verification, SlowAPI rate limits, HSTS/CSP headers"},
        ],
        "audit_logs": [
            {
                "id": log.id,
                "event_type": log.event_type,
                "ip_address": log.ip_address,
                "status": log.status,
                "detail": log.detail,
                "created_at": log.created_at.isoformat(),
            }
            for log in logs
        ],
    }


@app.get("/api/v1/security/export-all")
def export_entire_vault(
    request: Request,
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """GDPR data portability export of all user's decrypted policy insights."""
    docs = (
        db.query(PolicyDocument)
        .filter(PolicyDocument.user_id == user["user_id"])
        .order_by(PolicyDocument.created_at.desc())
        .all()
    )
    exported_docs = []
    for d in docs:
        exported_docs.append(
            {
                "document_id": d.id,
                "filename": d.filename,
                "file_type": d.file_type,
                "sha256_hash": d.sha256_hash,
                "category": d.category,
                "risk_score": d.risk_score,
                "pii_redacted": d.pii_redacted_count,
                "created_at": d.created_at.isoformat(),
                "analysis": json.loads(_decrypt_doc_field(d.encrypted_analysis_json, user["user_id"])),
            }
        )
    _log_audit(db, "VAULT_EXPORT_ALL", request, user_id=user["user_id"], detail=f"Exported {len(exported_docs)} encrypted records")
    return {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "user_email": user["email"],
        "total_documents": len(exported_docs),
        "documents": exported_docs,
    }


@app.get("/api/v1/security/audit-pdf")
@limiter.limit("20/hour")
def export_security_audit_pdf(
    request: Request,
    event_type: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Exports a formatted multi-page Security & Audit Trail PDF report."""
    overview = security_overview(user=user, db=db)
    docs = (
        db.query(PolicyDocument)
        .filter(PolicyDocument.user_id == user["user_id"])
        .order_by(PolicyDocument.created_at.desc())
        .all()
    )
    doc_items = [
        {
            "filename": d.filename,
            "category": d.category,
            "risk_score": d.risk_score,
            "pii_redacted": d.pii_redacted_count,
            "sha256_hash": d.sha256_hash,
        }
        for d in docs
    ]

    log_query = db.query(SecurityAuditLog).filter(SecurityAuditLog.user_id == user["user_id"])
    if event_type and event_type != "All":
        log_query = log_query.filter(SecurityAuditLog.event_type == event_type)
    if status and status != "All":
        log_query = log_query.filter(SecurityAuditLog.status == status)
    logs = log_query.order_by(SecurityAuditLog.created_at.desc()).limit(100).all()

    _log_audit(db, "AUDIT_PDF_EXPORT", request, user_id=user["user_id"], detail=f"Exported formatted Security & Audit PDF ({len(logs)} events)")

    audit_items = [
        {
            "event_type": log.event_type,
            "status": log.status,
            "ip_address": log.ip_address,
            "detail": log.detail,
            "created_at": log.created_at.isoformat(),
        }
        for log in logs
    ]

    hooks = (
        db.query(WebhookConfig)
        .filter(WebhookConfig.user_id == user["user_id"])
        .order_by(WebhookConfig.created_at.desc())
        .all()
    )
    deliveries = (
        db.query(WebhookDeliveryLog)
        .filter(WebhookDeliveryLog.user_id == user["user_id"])
        .order_by(WebhookDeliveryLog.created_at.desc())
        .limit(25)
        .all()
    )

    pdf_bytes = generate_security_audit_pdf(
        user_email=user["email"],
        metrics=overview["metrics"],
        defense_layers=overview["defense_layers"],
        documents=doc_items,
        audit_logs=audit_items,
        webhooks=[
            {
                "name": h.name,
                "target_url": h.target_url,
                "risk_threshold": h.risk_threshold,
                "is_active": h.is_active,
            }
            for h in hooks
        ],
        deliveries=[
            {
                "event_type": dl.event_type,
                "status": dl.status,
                "http_status": dl.http_status,
                "risk_score": dl.risk_score,
                "created_at": dl.created_at.isoformat(),
            }
            for dl in deliveries
        ],
    )

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="policyguard-security-audit-report.pdf"'
        },
    )


# --- Real-Time High-Risk Webhooks ---
@app.get("/api/v1/webhooks")
def list_webhooks(user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    hooks = (
        db.query(WebhookConfig)
        .filter(WebhookConfig.user_id == user["user_id"])
        .order_by(WebhookConfig.created_at.desc())
        .all()
    )
    deliveries = (
        db.query(WebhookDeliveryLog)
        .filter(WebhookDeliveryLog.user_id == user["user_id"])
        .order_by(WebhookDeliveryLog.created_at.desc())
        .limit(20)
        .all()
    )
    return {
        "webhooks": [
            {
                "id": h.id,
                "name": h.name,
                "target_url": h.target_url,
                "secret_hint": h.secret_hint,
                "risk_threshold": h.risk_threshold,
                "is_active": h.is_active,
                "created_at": h.created_at.isoformat(),
            }
            for h in hooks
        ],
        "deliveries": [
            {
                "id": dl.id,
                "webhook_id": dl.webhook_id,
                "doc_id": dl.doc_id,
                "event_type": dl.event_type,
                "risk_score": dl.risk_score,
                "status": dl.status,
                "http_status": dl.http_status,
                "response_excerpt": dl.response_excerpt,
                "created_at": dl.created_at.isoformat(),
            }
            for dl in deliveries
        ],
    }


@app.post("/api/v1/webhooks")
@limiter.limit("20/hour")
def create_webhook(
    request: Request,
    body: WebhookCreateRequest,
    user: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    try:
        validated_url = validate_webhook_url(body.target_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    raw_secret = (body.signing_secret or "").strip() or f"pgwh_{secrets.token_hex(24)}"
    secret_hint = f"...{raw_secret[-4:]}" if len(raw_secret) >= 4 else "****"

    hook = WebhookConfig(
        user_id=user["user_id"],
        name=body.name.strip(),
        target_url=validated_url,
        encrypted_secret=encrypt_text(raw_secret, aad=user["user_id"]),
        secret_hint=secret_hint,
        risk_threshold=body.risk_threshold,
        is_active=True,
    )
    db.add(hook)
    db.commit()
    db.refresh(hook)

    _log_audit(db, "WEBHOOK_CREATED", request, user_id=user["user_id"], detail=f"Created webhook '{hook.name}' (threshold>={hook.risk_threshold})")
    return {
        "webhook": {
            "id": hook.id,
            "name": hook.name,
            "target_url": hook.target_url,
            "secret_hint": hook.secret_hint,
            "risk_threshold": hook.risk_threshold,
            "is_active": hook.is_active,
            "created_at": hook.created_at.isoformat(),
        },
        "signing_secret": raw_secret,
    }


@app.post("/api/v1/webhooks/{webhook_id}/test")
@limiter.limit("30/hour")
def test_webhook(
    request: Request,
    webhook_id: str,
    user: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    hook = db.query(WebhookConfig).filter(
        WebhookConfig.id == webhook_id, WebhookConfig.user_id == user["user_id"]
    ).first()
    if not hook:
        raise HTTPException(status_code=404, detail="Webhook not found.")

    payload = {
        "event": "WEBHOOK_TEST",
        "message": "PolicyGuard AI real-time high-risk webhook test ping.",
        "webhook_id": hook.id,
        "webhook_name": hook.name,
        "risk_threshold": hook.risk_threshold,
    }
    result = _deliver_single_webhook(
        db=db,
        webhook=hook,
        payload=payload,
        event_type="WEBHOOK_TEST",
        doc_id=None,
        risk_score=hook.risk_threshold,
    )
    return result


@app.patch("/api/v1/webhooks/{webhook_id}")
def update_webhook(
    request: Request,
    webhook_id: str,
    body: WebhookUpdateRequest,
    user: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    hook = db.query(WebhookConfig).filter(
        WebhookConfig.id == webhook_id, WebhookConfig.user_id == user["user_id"]
    ).first()
    if not hook:
        raise HTTPException(status_code=404, detail="Webhook not found.")

    if body.name is not None:
        hook.name = body.name.strip()
    if body.risk_threshold is not None:
        hook.risk_threshold = body.risk_threshold
    if body.is_active is not None:
        hook.is_active = body.is_active
    db.commit()
    db.refresh(hook)

    _log_audit(db, "WEBHOOK_UPDATED", request, user_id=user["user_id"], detail=f"Updated webhook '{hook.name}' (active={hook.is_active})")
    return {
        "id": hook.id,
        "name": hook.name,
        "target_url": hook.target_url,
        "secret_hint": hook.secret_hint,
        "risk_threshold": hook.risk_threshold,
        "is_active": hook.is_active,
    }


@app.delete("/api/v1/webhooks/{webhook_id}")
def delete_webhook(
    request: Request,
    webhook_id: str,
    user: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    hook = db.query(WebhookConfig).filter(
        WebhookConfig.id == webhook_id, WebhookConfig.user_id == user["user_id"]
    ).first()
    if not hook:
        raise HTTPException(status_code=404, detail="Webhook not found.")

    name = hook.name
    db.query(WebhookDeliveryLog).filter(
        WebhookDeliveryLog.webhook_id == webhook_id,
        WebhookDeliveryLog.user_id == user["user_id"],
    ).delete()
    db.delete(hook)
    db.commit()
    _log_audit(db, "WEBHOOK_DELETED", request, user_id=user["user_id"], detail=f"Deleted webhook '{name}'")
    return {"status": "deleted", "webhook_id": webhook_id}
