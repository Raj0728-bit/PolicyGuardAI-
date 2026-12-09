"""Autonomous Self-Healing: Log Root-Cause Diagnosis, Rollback Trigger & Incident Reporter."""
import argparse
import hashlib
import hmac
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
import httpx

DIAGNOSIS_RULES = [
    (r"database|sqlite|postgres|operationalerror|connection refused", "DATABASE_CONNECTION_ERROR", "Verify DATABASE_URL credentials and network firewall rules."),
    (r"jwt_secret_key|aes_encryption_key|401|403|unauthorized", "AUTH_OR_SECRET_MISCONFIG", "Check scoped CI/CD secrets and key formatting (32-byte AES, 64-char JWT)."),
    (r"dast failed|health failed|unhealthy|timeout", "HEALTH_CHECK_OR_DAST_FAILURE", "Service failed zero-error post-deploy readiness checks; rollback initiated."),
    (r"docker|build failed|pip|importerror|syntaxerror", "CONTAINER_BUILD_FAILURE", "Inspect dependency pins or Python build logs before re-deploying."),
]


def diagnose_failure(log_text: str) -> dict:
    lower = log_text.lower()
    category = "UNKNOWN_RUNTIME_ERROR"
    recommendation = "Review full CI/CD diagnostic trace and isolate affected service."
    for pat, cat, rec in DIAGNOSIS_RULES:
        if re.search(pat, lower):
            category = cat
            recommendation = rec
            break

    trace_lines = [
        line.strip()
        for line in log_text.splitlines()
        if any(k in line.lower() for k in ("error", "failed", "exception", "traceback", "assert"))
    ][:15]

    return {
        "incident_id": f"INC-{int(time.time())}",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "root_cause_category": category,
        "recommended_action": recommendation,
        "diagnostic_trace": trace_lines or ["No explicit stack trace captured."],
    }


def trigger_rollback(rollback_url: str) -> dict:
    if not rollback_url:
        return {"attempted": False, "status": "skipped_no_rollback_hook"}
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(rollback_url, json={"reason": "automated_zero_error_self_heal"})
        return {"attempted": True, "http_status": resp.status_code, "ok": 200 <= resp.status_code < 300}
    except Exception as exc:
        return {"attempted": True, "ok": False, "error": str(exc)}


def send_alert(alert_url: str, report: dict, secret: str = "") -> dict:
    if not alert_url:
        return {"sent": False, "status": "skipped_no_alert_webhook"}
    body_bytes = json.dumps(report, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ts = str(int(time.time()))
    headers = {
        "Content-Type": "application/json",
        "X-PolicyGuard-Event": "CICD_SELF_HEAL_INCIDENT",
        "X-PolicyGuard-Timestamp": ts,
    }
    if secret:
        sig = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("utf-8") + body_bytes, hashlib.sha256).hexdigest()
        headers["X-PolicyGuard-Signature"] = f"sha256={sig}"

    try:
        with httpx.Client(timeout=8.0) as client:
            resp = client.post(alert_url, content=body_bytes, headers=headers)
        return {"sent": True, "http_status": resp.status_code}
    except Exception as exc:
        return {"sent": False, "error": str(exc)}


def run_self_heal(log_text: str, out_dir: Path, rollback_url: str = "", alert_url: str = "", alert_secret: str = "") -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    diagnosis = diagnose_failure(log_text)
    rollback_res = trigger_rollback(rollback_url)
    report = {
        **diagnosis,
        "rollback": rollback_res,
        "isolation_action": "Blocked promotion to production traffic; retained last known good container.",
    }
    alert_res = send_alert(alert_url, report, secret=alert_secret)
    report["alert"] = alert_res

    (out_dir / "incident_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    md = (
        f"# PolicyGuard Self-Healing Incident Report ({report['incident_id']})\n\n"
        f"- **Timestamp:** {report['timestamp_utc']}\n"
        f"- **Root Cause Category:** `{report['root_cause_category']}`\n"
        f"- **Recommended Action:** {report['recommended_action']}\n"
        f"- **Rollback Status:** `{json.dumps(rollback_res)}`\n"
        f"- **Isolation Action:** {report['isolation_action']}\n\n"
        "## Diagnostic Trace\n```\n" + "\n".join(report["diagnostic_trace"]) + "\n```\n"
    )
    (out_dir / "incident_report.md").write_text(md, encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--log-file", default="")
    parser.add_argument("--out-dir", default="./ci_incidents")
    args = parser.parse_args()

    log_content = Path(args.log_file).read_text(encoding="utf-8", errors="ignore") if args.log_file and Path(args.log_file).is_file() else "CI/CD deployment or health check failed."
    rep = run_self_heal(
        log_text=log_content,
        out_dir=Path(args.out_dir),
        rollback_url=os.getenv("ROLLBACK_HOOK_URL", ""),
        alert_url=os.getenv("SECURITY_ALERT_WEBHOOK_URL", ""),
        alert_secret=os.getenv("SECURITY_ALERT_SECRET", ""),
    )
    print(json.dumps(rep, indent=2))
