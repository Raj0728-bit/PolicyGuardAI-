"""Dynamic Application Security Testing (DAST) & Post-Deploy Health Verification."""
import argparse
import secrets
import sys
import httpx


def run_dast(base_url: str) -> None:
    base = base_url.rstrip("/")
    with httpx.Client(timeout=15.0) as client:
        # 1. Health & DB check
        health = client.get(f"{base}/api/v1/health")
        assert health.status_code == 200, f"Health failed: {health.status_code}"
        hdata = health.json()
        assert hdata.get("status") == "healthy", f"Unhealthy status: {hdata}"
        assert hdata.get("database") == "connected", f"DB not connected: {hdata}"

        # 2. Security headers verification
        for hdr, expected in [
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
        ]:
            val = health.headers.get(hdr)
            assert val == expected, f"Header mismatch {hdr}: {val}"
        assert "Strict-Transport-Security" in health.headers, "Missing HSTS header"

        # 3. Static web-app assets (zero 404s)
        for asset in ("/", "/styles.css", "/app.js", "/icon.png", "/favicon.ico"):
            r = client.get(f"{base}{asset}")
            assert r.status_code == 200, f"Asset {asset} returned {r.status_code}"

        # 4. Auth rejection on protected route
        unauth = client.get(f"{base}/api/v1/documents")
        assert unauth.status_code in {401, 403}, f"Protected route leaked without auth: {unauth.status_code}"

        # 5. End-to-end Auth -> PII Scrub -> Scan -> NLQ -> Audit PDF -> Purge -> Logout
        email = f"dast_{secrets.token_hex(4)}@example.com"
        pw = "DastSecurePass99!"
        reg = client.post(
            f"{base}/api/v1/auth/register",
            json={"email": email, "password": pw, "full_name": "DAST Probe"},
        )
        assert reg.status_code == 200, f"Register failed: {reg.text}"
        token = reg.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        scan = client.post(
            f"{base}/api/v1/documents/scan-text",
            headers=headers,
            json={
                "title": "DAST Smoke Privacy Policy",
                "text": "Contact sec@example.com. We comply with GDPR and protect data with encryption.",
            },
        )
        assert scan.status_code == 200, f"Scan failed: {scan.text}"
        sdata = scan.json()
        assert sdata["pii_redacted"] >= 1, "PII redaction failed during DAST"
        doc_id = sdata["document_id"]

        nlq = client.post(
            f"{base}/api/v1/nlq/query",
            headers=headers,
            json={"query": "GDPR encryption"},
        )
        assert nlq.status_code == 200, f"NLQ failed: {nlq.text}"

        pdf = client.get(f"{base}/api/v1/security/audit-pdf", headers=headers)
        assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-"), "Audit PDF generation failed"

        purge = client.delete(f"{base}/api/v1/documents/{doc_id}", headers=headers)
        assert purge.status_code == 200, f"Purge failed: {purge.text}"

        logout = client.post(f"{base}/api/v1/auth/logout", headers=headers)
        assert logout.status_code == 200, f"Logout failed: {logout.text}"
        assert client.get(f"{base}/api/v1/auth/me", headers=headers).status_code == 401, "Revoked token still accepted"

    print(f"DAST & POST-DEPLOY VERIFICATION PASSED against {base}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    args = parser.parse_args()
    try:
        run_dast(args.base_url)
    except Exception as exc:
        print(f"DAST FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
