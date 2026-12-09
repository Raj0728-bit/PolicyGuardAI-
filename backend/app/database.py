import os
import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    create_engine,
    Column,
    String,
    Text,
    Integer,
    DateTime,
    ForeignKey,
    Boolean,
    text,
)
from sqlalchemy.orm import declarative_base, sessionmaker
from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./policyguard.db")
if DATABASE_URL.startswith("sqlite:///"):
    _sqlite_path = DATABASE_URL.replace("sqlite:///", "", 1)
    if _sqlite_path and _sqlite_path != ":memory:":
        os.makedirs(os.path.dirname(os.path.abspath(_sqlite_path)), exist_ok=True)
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    email = Column(String, unique=True, index=True, nullable=False)
    full_name = Column(String, default="")
    role = Column(String, default="admin", nullable=False)  # admin | analyst | viewer
    password_hash = Column(String, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    token_version = Column(Integer, default=1, nullable=False)
    failed_login_attempts = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class PolicyDocument(Base):
    __tablename__ = "policy_documents"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), index=True, nullable=False)
    filename = Column(String, nullable=False)
    file_type = Column(String, nullable=False)
    file_size_bytes = Column(Integer, default=0, nullable=False)
    sha256_hash = Column(String, default="", nullable=False)
    word_count = Column(Integer, default=0, nullable=False)
    page_count = Column(Integer, default=1, nullable=False)
    category = Column(String, default="Uncategorized", nullable=False)
    risk_score = Column(Integer, default=0, nullable=False)
    risk_level = Column(String, default="Low", nullable=False)
    analysis_mode = Column(String, default="gemini", nullable=False)
    pii_redacted_count = Column(Integer, default=0, nullable=False)
    pii_breakdown_json = Column(Text, default="{}", nullable=False)
    encrypted_text = Column(Text, nullable=False)
    encrypted_analysis_json = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class QAHistory(Base):
    __tablename__ = "qa_history"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), index=True, nullable=False)
    doc_id = Column(String, ForeignKey("policy_documents.id"), index=True, nullable=False)
    encrypted_question = Column(Text, nullable=False)
    encrypted_answer = Column(Text, nullable=False)
    citations_json = Column(Text, default="[]", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class RevokedToken(Base):
    __tablename__ = "revoked_tokens"

    jti = Column(String, primary_key=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class SecurityAuditLog(Base):
    __tablename__ = "security_audit_logs"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, index=True, nullable=True)
    event_type = Column(String, index=True, nullable=False)
    ip_address = Column(String, default="unknown", nullable=False)
    status = Column(String, default="success", nullable=False)
    detail = Column(String, default="", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class WebhookConfig(Base):
    __tablename__ = "webhook_configs"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), index=True, nullable=False)
    name = Column(String, nullable=False)
    target_url = Column(String, nullable=False)
    encrypted_secret = Column(Text, nullable=False)
    secret_hint = Column(String, default="", nullable=False)
    risk_threshold = Column(Integer, default=70, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class WebhookDeliveryLog(Base):
    __tablename__ = "webhook_delivery_logs"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, index=True, nullable=False)
    webhook_id = Column(String, ForeignKey("webhook_configs.id"), index=True, nullable=False)
    doc_id = Column(String, nullable=True)
    event_type = Column(String, nullable=False)
    risk_score = Column(Integer, default=0, nullable=False)
    status = Column(String, default="delivered", nullable=False)
    http_status = Column(Integer, nullable=True)
    response_excerpt = Column(String, default="", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class RemediationPlan(Base):
    __tablename__ = "remediation_plans"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), index=True, nullable=False)
    doc_id = Column(String, ForeignKey("policy_documents.id"), index=True, nullable=False)
    original_risk_score = Column(Integer, default=0, nullable=False)
    projected_risk_score = Column(Integer, default=0, nullable=False)
    encrypted_plan_json = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class CicdToken(Base):
    __tablename__ = "cicd_tokens"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), index=True, nullable=False)
    name = Column(String, nullable=False)
    token_hash = Column(String, unique=True, index=True, nullable=False)
    token_prefix = Column(String, nullable=False)
    max_risk_threshold = Column(Integer, default=70, nullable=False)
    fail_on_high_severity = Column(Boolean, default=True, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


def init_db():
    Base.metadata.create_all(bind=engine)
    # Lightweight auto-migration for existing SQLite databases
    if DATABASE_URL.startswith("sqlite"):
        with engine.connect() as conn:
            cols = [row[1] for row in conn.execute(text("PRAGMA table_info(users)")).fetchall()]
            if "role" not in cols:
                conn.execute(text("ALTER TABLE users ADD COLUMN role VARCHAR DEFAULT 'admin' NOT NULL"))
                conn.commit()


def purge_expired_revoked_tokens(db):
    now = utcnow()
    db.query(RevokedToken).filter(RevokedToken.expires_at < now).delete()
    db.commit()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
