import os
import hmac
import json
import time
import socket
import hashlib
import ipaddress
from urllib.parse import urlparse
import httpx
from sqlalchemy.orm import Session

from app.database import SessionLocal, WebhookConfig, WebhookDeliveryLog, SecurityAuditLog
from app.security import decrypt_text

ENVIRONMENT = os.getenv("ENVIRONMENT", "development").lower()
ALLOW_PRIVATE_WEBHOOKS = os.getenv("ALLOW_PRIVATE_WEBHOOKS", "false").lower() == "true"


def validate_webhook_url(raw_url: str) -> str:
    """Validates webhook URLs and blocks SSRF targets (cloud metadata & private networks in prod)."""
    url = raw_url.strip()
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Webhook URL must use http:// or https://.")
    if not parsed.hostname:
        raise ValueError("Webhook URL must include a valid hostname.")

    host = parsed.hostname.lower()
    if host in {"metadata.google.internal", "169.254.169.254"}:
        raise ValueError("Cloud metadata endpoints are strictly blocked.")

    # Check literal IP or resolved DNS addresses
    ips_to_check = []
    try:
        ips_to_check.append(ipaddress.ip_address(host))
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                ips_to_check.append(ipaddress.ip_address(info[4][0]))
        except socket.gaierror:
            # Allow unresolved external domains in dev/test; delivery will report failure safely
            if ENVIRONMENT == "production":
                raise ValueError("Could not resolve webhook hostname.")

    for ip in ips_to_check:
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError("Webhook target IP range is not permitted.")
        if (ENVIRONMENT == "production" and not ALLOW_PRIVATE_WEBHOOKS) and (
            ip.is_private or ip.is_loopback or ip.is_reserved
        ):
            raise ValueError("Private/loopback webhook targets are blocked in production.")

    return url


def sign_webhook_payload(secret: str, timestamp: str, body_bytes: bytes) -> str:
    signed_content = f"{timestamp}.".encode("utf-8") + body_bytes
    digest = hmac.new(secret.encode("utf-8"), signed_content, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _deliver_single_webhook(
    db: Session,
    webhook: WebhookConfig,
    payload: dict,
    event_type: str,
    doc_id: str | None,
    risk_score: int,
) -> dict:
    try:
        secret = decrypt_text(webhook.encrypted_secret, aad=webhook.user_id)
    except Exception:
        secret = decrypt_text(webhook.encrypted_secret)

    body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ts = str(int(time.time()))
    signature = sign_webhook_payload(secret, ts, body_bytes)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "PolicyGuard-Webhook/3.1",
        "X-PolicyGuard-Event": event_type,
        "X-PolicyGuard-Timestamp": ts,
        "X-PolicyGuard-Signature": signature,
    }

    http_status = None
    status_str = "failed"
    excerpt = ""

    for attempt in range(2):
        try:
            with httpx.Client(timeout=5.0, follow_redirects=False) as client:
                resp = client.post(webhook.target_url, content=body_bytes, headers=headers)
            http_status = resp.status_code
            excerpt = (resp.text or "")[:200]
            if 200 <= resp.status_code < 300:
                status_str = "delivered"
                break
            if resp.status_code < 500:
                break
        except Exception as exc:
            excerpt = str(exc)[:200]

    delivery = WebhookDeliveryLog(
        user_id=webhook.user_id,
        webhook_id=webhook.id,
        doc_id=doc_id,
        event_type=event_type,
        risk_score=risk_score,
        status=status_str,
        http_status=http_status,
        response_excerpt=excerpt,
    )
    db.add(delivery)
    db.add(
        SecurityAuditLog(
            user_id=webhook.user_id,
            event_type="WEBHOOK_DISPATCH" if status_str == "delivered" else "WEBHOOK_FAILED",
            ip_address="background-worker",
            status="success" if status_str == "delivered" else "failed",
            detail=f"{event_type} -> {webhook.name} (http={http_status}, risk={risk_score})",
        )
    )
    db.commit()

    return {
        "delivery_id": delivery.id,
        "webhook_id": webhook.id,
        "status": status_str,
        "http_status": http_status,
        "response_excerpt": excerpt,
    }


def dispatch_high_risk_webhooks(
    user_id: str,
    doc_id: str,
    filename: str,
    category: str,
    risk_score: int,
    risk_level: str,
    pii_redacted: int,
    analysis: dict,
):
    """Background task: notifies active user webhooks whenever risk_score >= threshold."""
    db = SessionLocal()
    try:
        hooks = (
            db.query(WebhookConfig)
            .filter(
                WebhookConfig.user_id == user_id,
                WebhookConfig.is_active == True,  # noqa: E712
                WebhookConfig.risk_threshold <= risk_score,
            )
            .all()
        )
        if not hooks:
            return

        payload = {
            "event": "HIGH_RISK_DETECTED",
            "timestamp": int(time.time()),
            "document_id": doc_id,
            "filename": filename,
            "category": category,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "pii_redacted_count": pii_redacted,
            "red_flags_count": len(analysis.get("red_flags", [])),
            "top_red_flags": [
                {"severity": f.get("severity"), "clause": f.get("clause_summary")}
                for f in analysis.get("red_flags", [])[:5]
            ],
            "risk_dimensions": analysis.get("risk_dimensions", {}),
        }

        for hook in hooks:
            _deliver_single_webhook(
                db=db,
                webhook=hook,
                payload=payload,
                event_type="HIGH_RISK_DETECTED",
                doc_id=doc_id,
                risk_score=risk_score,
            )
    finally:
        db.close()
