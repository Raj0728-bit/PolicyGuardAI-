import io
import os
import sys
import json
import tempfile
from pathlib import Path

# Point tests at isolated temp storage before importing app modules
_TEST_DIR = tempfile.mkdtemp(prefix="pg_test_")
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_TEST_DIR) / 'test_policyguard.db'}"
os.environ["CHROMA_STORE_PATH"] = str(Path(_TEST_DIR) / "chroma_test")
os.environ["GEMINI_API_KEY"] = ""  # Force deterministic local heuristic mode in CI tests

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import pymupdf
from docx import Document
from openpyxl import Workbook
from pptx import Presentation
import pytest
from fastapi.testclient import TestClient

from app.security import (
    encrypt_text,
    decrypt_text,
    redact_pii,
    validate_password_strength,
    hash_password,
    verify_password,
    validate_file_signature,
)
from app.parser import extract_document_data
from app.main import app


client = TestClient(app)


def _register_and_login(email: str, password: str = "SecurePass123!"):
    r = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": "Test User"},
    )
    assert r.status_code == 200, r.text
    return r.json()


def test_aes_gcm_aad_tenant_isolation():
    ct = encrypt_text("confidential policy text", aad="user-a")
    assert decrypt_text(ct, aad="user-a") == "confidential policy text"
    with pytest.raises(Exception):
        decrypt_text(ct, aad="user-b")


def test_pii_redaction_and_luhn_accuracy():
    sample = (
        "Contact jane.doe@example.com or +1 (415) 555-0199. "
        "SSN 123-45-6789, Card 4111 1111 1111 1111, "
        "Policy Ref 1234-5678-9012-3456 (invalid Luhn), "
        "Server 192.168.1.45, Key AKIAIOSFODNN7EXAMPLE."
    )
    cleaned, count, breakdown = redact_pii(sample)
    assert "[REDACTED_EMAIL]" in cleaned
    assert "[REDACTED_PHONE]" in cleaned
    assert "[REDACTED_SSN_OR_ID]" in cleaned
    assert "[REDACTED_CREDIT_CARD]" in cleaned
    assert "[REDACTED_IP_ADDRESS]" in cleaned
    assert "[REDACTED_API_SECRET]" in cleaned
    # Non-Luhn number should remain intact
    assert "1234-5678-9012-3456" in cleaned
    assert count >= 6
    assert breakdown.get("CREDIT_CARD") == 1


def test_password_and_magic_byte_validation():
    ok, _ = validate_password_strength("weak")
    assert not ok
    ok, _ = validate_password_strength("StrongPass99")
    assert ok
    h = hash_password("StrongPass99")
    assert verify_password("StrongPass99", h)

    with pytest.raises(ValueError):
        validate_file_signature("pdf", b"MZ\x90\x00not-a-pdf")
    with pytest.raises(ValueError):
        validate_file_signature("txt", b"hello\x00binary")


def test_multiformat_parsers():
    # PDF
    pdf = pymupdf.open()
    page = pdf.new_page()
    page.insert_text((72, 72), "Privacy Policy: We collect email data and enforce mandatory binding arbitration.")
    pdf_bytes = pdf.tobytes()
    assert "binding arbitration" in extract_document_data("policy.pdf", pdf_bytes)["text"]

    # DOCX
    doc = Document()
    doc.add_paragraph("Terms of Service: Subscriptions auto-renew every 30 days with no refunds.")
    docx_buf = io.BytesIO()
    doc.save(docx_buf)
    assert "auto-renew" in extract_document_data("tos.docx", docx_buf.getvalue())["text"]

    # XLSX
    wb = Workbook()
    ws = wb.active
    ws.append(["Clause", "Risk"])
    ws.append(["Data Selling", "High"])
    xlsx_buf = io.BytesIO()
    wb.save(xlsx_buf)
    assert "Data Selling" in extract_document_data("matrix.xlsx", xlsx_buf.getvalue())["text"]

    # PPTX
    prs = Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    slide.shapes.title.text = "Security Policy"
    prs_buf = io.BytesIO()
    prs.save(prs_buf)
    assert "Security Policy" in extract_document_data("deck.pptx", prs_buf.getvalue())["text"]

    # HTML & JSON
    html_text = extract_document_data("p.html", b"<html><body><script>bad()</script><p>GDPR notice</p></body></html>")["text"]
    assert "GDPR notice" in html_text and "bad()" not in html_text
    json_text = extract_document_data("p.json", b'{"retention_days": 90}')["text"]
    assert "90" in json_text


def test_end_to_end_api_security_isolation_and_rag():
    root = client.get("/")
    assert root.status_code == 200
    assert "PolicyGuard AI" in root.text

    info = client.get("/api/v1/info")
    assert info.status_code == 200
    assert info.json()["version"] == "3.0.0"

    assert client.get("/styles.css").status_code == 200
    assert client.get("/app.js").status_code == 200
    assert client.get("/icon.png").status_code == 200

    fav = client.get("/favicon.ico")
    assert fav.status_code == 200

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["database"] == "connected"
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"
    assert health.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert "Strict-Transport-Security" in health.headers

    user_a = _register_and_login("alice@example.com")
    user_b = _register_and_login("bob@example.com")
    headers_a = {"Authorization": f"Bearer {user_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {user_b['access_token']}"}

    # Upload policy A (TXT)
    policy_a = (
        b"ACME PRIVACY POLICY\n"
        b"Contact privacy@acme.test or 415-555-0100.\n"
        b"We may sell your personal data to third-party data brokers.\n"
        b"Any dispute is subject to binding arbitration and a class-action waiver within 30 days.\n"
    )
    up_a = client.post(
        "/api/v1/documents/upload",
        headers=headers_a,
        files={"file": ("acme_privacy.txt", policy_a, "text/plain")},
    )
    assert up_a.status_code == 200, up_a.text
    res_a = up_a.json()
    doc_id_a = res_a["document_id"]
    assert res_a["pii_redacted"] >= 2
    assert res_a["analysis"]["risk_score"] >= 50
    assert res_a["analysis"]["category"] == "Privacy Policy"
    assert "identified" in res_a["analysis"]["data_sharing_practices"].lower()
    assert "data_monetization" in res_a["analysis"]["risk_dimensions"]

    # Scan second policy via scan-text for comparison
    scan_b = client.post(
        "/api/v1/documents/scan-text",
        headers=headers_a,
        json={
            "title": "Clean Open Source Policy",
            "text": (
                "We respect your privacy and comply with GDPR and CCPA. "
                "We do not share personal data with third-party advertisers. "
                "You may request full deletion within 15 days."
            ),
        },
    )
    assert scan_b.status_code == 200, scan_b.text
    doc_id_b = scan_b.json()["document_id"]

    # Tenant isolation checks: User B must not see or access User A's docs
    assert client.get("/api/v1/documents", headers=headers_b).json() == []
    assert client.get(f"/api/v1/documents/{doc_id_a}", headers=headers_b).status_code == 404
    assert (
        client.post(f"/api/v1/documents/{doc_id_a}/qa", headers=headers_b, json={"question": "arbitration?"}).status_code
        == 404
    )
    assert client.delete(f"/api/v1/documents/{doc_id_a}", headers=headers_b).status_code == 404

    # RAG Q&A for User A
    qa = client.post(
        f"/api/v1/documents/{doc_id_a}/qa",
        headers=headers_a,
        json={"question": "Does Acme sell data or require binding arbitration?"},
    )
    assert qa.status_code == 200, qa.text
    assert len(qa.json()["citations"]) >= 1

    # Compare policies
    cmp_res = client.post(
        "/api/v1/documents/compare",
        headers=headers_a,
        json={"doc_id_a": doc_id_a, "doc_id_b": doc_id_b},
    )
    assert cmp_res.status_code == 200, cmp_res.text
    assert "comparison" in cmp_res.json()

    # Export Markdown report
    exp = client.get(f"/api/v1/documents/{doc_id_a}/export?format=markdown", headers=headers_a)
    assert exp.status_code == 200
    assert "PolicyGuard AI" in exp.text

    # Security overview & GDPR export
    sec = client.get("/api/v1/security/overview", headers=headers_a)
    assert sec.status_code == 200
    assert sec.json()["metrics"]["total_documents"] == 2
    assert len(sec.json()["audit_logs"]) >= 3

    gdpr_export = client.get("/api/v1/security/export-all", headers=headers_a)
    assert gdpr_export.status_code == 200
    assert gdpr_export.json()["total_documents"] == 2

    # Change password & verify old token is invalidated
    pw_change = client.post(
        "/api/v1/auth/change-password",
        headers=headers_a,
        json={"current_password": "SecurePass123!", "new_password": "NewStrongPass456!"},
    )
    assert pw_change.status_code == 200
    assert client.get("/api/v1/auth/me", headers=headers_a).status_code == 401
    headers_a = {"Authorization": f"Bearer {pw_change.json()['access_token']}"}
    user_a["refresh_token"] = pw_change.json()["refresh_token"]

    # Refresh token rotation
    ref = client.post("/api/v1/auth/refresh", json={"refresh_token": user_a["refresh_token"]})
    assert ref.status_code == 200
    # Reusing old refresh token must fail
    ref_replay = client.post("/api/v1/auth/refresh", json={"refresh_token": user_a["refresh_token"]})
    assert ref_replay.status_code == 401

    # Purge & Logout
    new_headers_a = {"Authorization": f"Bearer {ref.json()['access_token']}"}
    del_res = client.delete(f"/api/v1/documents/{doc_id_a}", headers=new_headers_a)
    assert del_res.status_code == 200
    assert client.get(f"/api/v1/documents/{doc_id_a}", headers=new_headers_a).status_code == 404

    logout_res = client.post("/api/v1/auth/logout", headers=new_headers_a)
    assert logout_res.status_code == 200
    # Revoked token must now be rejected
    assert client.get("/api/v1/auth/me", headers=new_headers_a).status_code == 401


def test_bruteforce_account_lockout():
    _register_and_login("locktest@example.com", "ValidPass123")
    for _ in range(5):
        r = client.post(
            "/api/v1/auth/login",
            json={"email": "locktest@example.com", "password": "WrongPassword1"},
        )
        assert r.status_code == 401

    locked = client.post(
        "/api/v1/auth/login",
        json={"email": "locktest@example.com", "password": "ValidPass123"},
    )
    assert locked.status_code == 429
