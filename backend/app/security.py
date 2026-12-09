import os
import re
import json
import uuid
import base64
import hashlib
import secrets
from pathlib import Path
from datetime import datetime, timedelta, timezone
import bcrypt
import jwt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from dotenv import load_dotenv

from app.database import get_db, User, RevokedToken

load_dotenv()

ENVIRONMENT = os.getenv("ENVIRONMENT", "development").lower()
REQUIRE_EXPLICIT_SECRETS = os.getenv("REQUIRE_EXPLICIT_SECRETS", "false").lower() == "true"


def _load_or_bootstrap_keys() -> tuple[str, bytes]:
    jwt_env = os.getenv("JWT_SECRET_KEY", "").strip()
    aes_env = os.getenv("AES_ENCRYPTION_KEY", "").strip()
    has_jwt = bool(jwt_env) and not jwt_env.startswith("replace_with")
    has_aes = bool(aes_env) and not aes_env.startswith("replace_with")

    if has_jwt and has_aes:
        aes_bytes = base64.b64decode(aes_env)
        if len(aes_bytes) != 32:
            raise RuntimeError("AES_ENCRYPTION_KEY must decode to exactly 32 bytes (256 bits).")
        return jwt_env, aes_bytes

    if ENVIRONMENT == "production" and REQUIRE_EXPLICIT_SECRETS:
        raise RuntimeError("JWT_SECRET_KEY and AES_ENCRYPTION_KEY must be explicitly set.")

    if ENVIRONMENT == "production":
        key_file = Path(os.getenv("RUNTIME_KEY_FILE", "/app/data/.policyguard_keys.json"))
        key_file.parent.mkdir(parents=True, exist_ok=True)
        if key_file.is_file():
            stored = json.loads(key_file.read_text(encoding="utf-8"))
            jwt_val = jwt_env if has_jwt else stored["jwt_secret"]
            aes_val = base64.b64decode(aes_env) if has_aes else base64.b64decode(stored["aes_key_b64"])
            return jwt_val, aes_val

        jwt_val = jwt_env if has_jwt else secrets.token_hex(32)
        aes_val = base64.b64decode(aes_env) if has_aes else AESGCM.generate_key(bit_length=256)
        key_file.write_text(
            json.dumps({"jwt_secret": jwt_val, "aes_key_b64": base64.b64encode(aes_val).decode("utf-8")}),
            encoding="utf-8",
        )
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return jwt_val, aes_val

    jwt_val = jwt_env if has_jwt else hashlib.sha256(b"policyguard-local-dev-jwt-secret").hexdigest()
    aes_val = (
        base64.b64decode(aes_env)
        if has_aes
        else hashlib.sha256(b"policyguard-local-dev-aes-256-key").digest()
    )
    if len(aes_val) != 32:
        raise RuntimeError("AES_ENCRYPTION_KEY must decode to exactly 32 bytes (256 bits).")
    return jwt_val, aes_val


JWT_SECRET, AES_KEY = _load_or_bootstrap_keys()
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "120"))
REFRESH_TOKEN_EXPIRE_DAYS = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))

aesgcm = AESGCM(AES_KEY)
bearer_scheme = HTTPBearer()


# --- Password Hashing & Strength Validation ---
COMMON_WEAK_PASSWORDS = {
    "password", "password1", "password123", "12345678", "123456789",
    "qwerty123", "admin123", "letmein1", "welcome1", "changeme",
}


def validate_password_strength(password: str) -> tuple[bool, str]:
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password must not exceed 128 characters."
    if password.lower() in COMMON_WEAK_PASSWORDS:
        return False, "Password is too common. Choose a stronger passphrase."
    has_letter = any(c.isalpha() for c in password)
    has_digit = any(c.isdigit() for c in password)
    if not (has_letter and has_digit):
        return False, "Password must include at least one letter and one number."
    return True, ""


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))


# --- JWT Authentication (Access + Refresh + Revocation) ---
VALID_ROLES = {"admin", "analyst", "viewer"}


def _build_token(
    user_id: str, email: str, token_type: str, token_version: int, delta: timedelta, role: str = "admin"
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "type": token_type,
        "tv": token_version,
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + delta,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def create_access_token(user_id: str, email: str, token_version: int = 1, role: str = "admin") -> str:
    return _build_token(
        user_id, email, "access", token_version, timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES), role=role
    )


def create_refresh_token(user_id: str, email: str, token_version: int = 1, role: str = "admin") -> str:
    return _build_token(
        user_id, email, "refresh", token_version, timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS), role=role
    )


def decode_jwt_token(token: str, expected_type: str = "access") -> dict:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has expired."
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token."
        )

    if payload.get("type") != expected_type:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type."
        )
    return payload


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> dict:
    payload = decode_jwt_token(credentials.credentials, expected_type="access")
    jti = payload.get("jti")
    if jti and db.query(RevokedToken).filter(RevokedToken.jti == jti).first():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has been revoked."
        )

    user = db.query(User).filter(User.id == payload["sub"]).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="User account inactive or missing."
        )
    if payload.get("tv") != user.token_version:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Session invalidated. Please log in again."
        )

    return {
        "user_id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": getattr(user, "role", "admin") or "admin",
        "jti": jti,
        "exp": payload.get("exp"),
        "token_version": user.token_version,
    }


def require_roles(*allowed_roles: str):
    """Least-privilege RBAC dependency enforcing explicit role permissions."""
    def _role_guard(user: dict = Depends(get_current_user)) -> dict:
        role = user.get("role", "viewer")
        if role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions for role '{role}'. Required: {', '.join(allowed_roles)}.",
            )
        return user

    return _role_guard


# --- AES-256-GCM Encryption at Rest (with Tenant AAD binding) ---
def encrypt_text(plaintext: str, aad: str | None = None) -> str:
    nonce = os.urandom(12)
    aad_bytes = aad.encode("utf-8") if aad else None
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad_bytes)
    return base64.b64encode(nonce + ciphertext).decode("utf-8")


def decrypt_text(encoded_payload: str, aad: str | None = None) -> str:
    raw = base64.b64decode(encoded_payload.encode("utf-8"))
    nonce, ciphertext = raw[:12], raw[12:]
    aad_bytes = aad.encode("utf-8") if aad else None
    return aesgcm.decrypt(nonce, ciphertext, aad_bytes).decode("utf-8")


# --- Advanced Pre-LLM PII & Secret Redaction ---
def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for i, ch in enumerate(reverse_digits):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


PII_PATTERNS = {
    "API_SECRET": (
        r"\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{36})\b"
    ),
    "EMAIL": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "SSN_OR_ID": r"\b\d{3}-\d{2}-\d{4}\b|\b\d{4}\s\d{4}\s\d{4}\b",
    "IBAN": r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,28}\b",
    "PHONE": r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)",
    "IP_ADDRESS": (
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    ),
}


def redact_pii(text: str) -> tuple[str, int, dict[str, int]]:
    """
    Masks PII and credentials before sending policy text to external LLMs.
    Uses Luhn verification for credit cards to prevent false positives on dates/IDs.
    Returns: (cleaned_text, total_redacted_count, breakdown_dict)
    """
    cleaned = text
    breakdown: dict[str, int] = {}
    total_count = 0

    # 1. Luhn-validated Credit Card redaction first
    cc_count = 0

    def _cc_repl(match: re.Match) -> str:
        nonlocal cc_count
        digits = re.sub(r"[\s-]", "", match.group(0))
        if _luhn_valid(digits):
            cc_count += 1
            return "[REDACTED_CREDIT_CARD]"
        return match.group(0)

    cleaned = re.sub(r"\b(?:\d[\s-]?){13,19}\b", _cc_repl, cleaned)
    if cc_count:
        breakdown["CREDIT_CARD"] = cc_count
        total_count += cc_count

    # 2. Regex-based PII & secret patterns
    for label, pattern in PII_PATTERNS.items():
        cleaned, count = re.subn(pattern, f"[REDACTED_{label}]", cleaned)
        if count:
            breakdown[label] = breakdown.get(label, 0) + count
            total_count += count

    return cleaned, total_count, breakdown


# --- Prompt Injection & Payload Sanitization ---
INJECTION_PATTERNS = [
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions",
    r"disregard\s+(?:all\s+)?(?:previous|system)\s+(?:instructions|prompts?)",
    r"reveal\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|api\s+key)",
    r"<\|im_start\|>|<\|endoftext\|>|###\s*system\s*:",
    r"you\s+are\s+now\s+(?:dan|unrestricted|jailbroken)",
]


def detect_and_sanitize_prompt_injection(text: str) -> tuple[str, list[str]]:
    """
    Detects and neutralizes prompt-injection directives in untrusted user/document input.
    Returns (sanitized_text, matched_patterns).
    """
    hits: list[str] = []
    cleaned = text
    for pat in INJECTION_PATTERNS:
        if re.search(pat, cleaned, flags=re.IGNORECASE):
            hits.append(pat)
            cleaned = re.sub(pat, "[NEUTRALIZED_DIRECTIVE]", cleaned, flags=re.IGNORECASE)
    return cleaned, hits


# --- Upload Sanitization & Magic-Byte Signature Verification ---
def sanitize_filename(filename: str | None) -> str:
    base = os.path.basename(filename or "untitled.txt")
    cleaned = re.sub(r"[^\w.\- ()]", "_", base).strip()
    return cleaned[:160] or "untitled.txt"


BINARY_SIGNATURES = {
    "pdf": (b"%PDF-",),
    "docx": (b"PK\x03\x04", b"PK\x05\x06"),
    "xlsx": (b"PK\x03\x04", b"PK\x05\x06"),
    "pptx": (b"PK\x03\x04", b"PK\x05\x06"),
    "png": (b"\x89PNG\r\n\x1a\n",),
    "jpg": (b"\xff\xd8\xff",),
    "jpeg": (b"\xff\xd8\xff",),
    "webp": (b"RIFF",),
}

TEXT_EXTENSIONS = {"txt", "md", "csv", "html", "htm", "json", "xml", "yaml", "yml", "log", "rtf"}


def validate_file_signature(ext: str, content: bytes) -> None:
    if not content:
        raise ValueError("Uploaded file is empty.")
    if ext in BINARY_SIGNATURES:
        sigs = BINARY_SIGNATURES[ext]
        if not any(content.startswith(sig) for sig in sigs):
            raise ValueError(f"File signature does not match .{ext} format.")
    elif ext in TEXT_EXTENSIONS:
        # Reject disguised binaries containing null bytes in the header
        if b"\x00" in content[:2048]:
            raise ValueError(f"Binary content detected inside text .{ext} upload.")
