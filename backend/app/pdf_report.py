import io
import html
import hashlib
from datetime import datetime, timezone
import pymupdf


def _esc(val) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _risk_badge_style(score: int) -> str:
    if score >= 70:
        return "background:#fee2e2;color:#b91c1c;"
    if score >= 40:
        return "background:#fef3c7;color:#b45309;"
    return "background:#d1fae5;color:#047857;"


def generate_security_audit_pdf(
    user_email: str,
    metrics: dict,
    defense_layers: list[dict],
    documents: list[dict],
    audit_logs: list[dict],
    webhooks: list[dict],
    deliveries: list[dict],
) -> bytes:
    """Renders an executive-formatted multi-page Security & Audit Trail PDF using PyMuPDF Story."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    report_seed = f"{user_email}|{generated_at}|{len(documents)}|{len(audit_logs)}".encode("utf-8")
    report_fingerprint = hashlib.sha256(report_seed).hexdigest()[:24].upper()

    pii_rows = "".join(
        f"<span class='chip'>{_esc(k)}: <b>{_esc(v)}</b></span> "
        for k, v in (metrics.get("pii_breakdown") or {}).items()
    ) or "<span class='muted'>No PII items detected across stored documents.</span>"

    defense_rows = "".join(
        f"""
        <tr>
          <td><b>{_esc(layer['name'])}</b></td>
          <td><span class='badge ok'>{_esc(layer['status'])}</span></td>
          <td>{_esc(layer['detail'])}</td>
        </tr>
        """
        for layer in defense_layers
    )

    doc_rows = "".join(
        f"""
        <tr>
          <td>{_esc(d['filename'][:42])}</td>
          <td>{_esc(d['category'])}</td>
          <td><span class='badge' style='{_risk_badge_style(int(d['risk_score']))}'>{_esc(d['risk_score'])}/100</span></td>
          <td>{_esc(d['pii_redacted'])}</td>
          <td class='mono'>{_esc((d.get('sha256_hash') or '')[:14])}...</td>
        </tr>
        """
        for d in documents[:30]
    ) or "<tr><td colspan='5' class='muted'>No encrypted policies stored yet.</td></tr>"

    webhook_rows = "".join(
        f"""
        <tr>
          <td><b>{_esc(w['name'])}</b></td>
          <td class='mono'>{_esc(w['target_url'][:45])}</td>
          <td>&ge; {_esc(w['risk_threshold'])}/100</td>
          <td><span class='badge {'ok' if w['is_active'] else 'warn'}'>{'Active' if w['is_active'] else 'Paused'}</span></td>
        </tr>
        """
        for w in webhooks
    ) or "<tr><td colspan='4' class='muted'>No real-time notification webhooks configured.</td></tr>"

    delivery_rows = "".join(
        f"""
        <tr>
          <td><b>{_esc(dl['event_type'])}</b></td>
          <td><span class='badge {'ok' if dl['status'] == 'delivered' else 'err'}'>{_esc(dl['status'])}</span></td>
          <td>{_esc(dl['http_status'] or 'N/A')}</td>
          <td>{_esc(dl['risk_score'])}/100</td>
          <td>{_esc(dl['created_at'][:19].replace('T', ' '))}</td>
        </tr>
        """
        for dl in deliveries[:25]
    ) or "<tr><td colspan='5' class='muted'>No webhook deliveries recorded yet.</td></tr>"

    audit_rows = "".join(
        f"""
        <tr>
          <td class='mono'>{_esc(log['created_at'][:19].replace('T', ' '))}</td>
          <td><b>{_esc(log['event_type'])}</b></td>
          <td><span class='badge {'ok' if log['status'] == 'success' else 'err'}'>{_esc(log['status'])}</span></td>
          <td class='mono'>{_esc(log['ip_address'])}</td>
          <td>{_esc(log['detail'])}</td>
        </tr>
        """
        for log in audit_logs
    ) or "<tr><td colspan='5' class='muted'>No audit events recorded.</td></tr>"

    css = """
    body { font-family: sans-serif; font-size: 9.5pt; color: #0f172a; line-height: 1.4; }
    .banner {
      background: #070b14; color: #f8fafc; padding: 16px 18px;
      border-bottom: 4px solid #0ea5e9; margin-bottom: 14px;
    }
    .banner h1 { margin: 0 0 4px 0; font-size: 16pt; color: #38bdf8; }
    .banner p { margin: 2px 0; font-size: 8.5pt; color: #cbd5e1; }
    h2 {
      font-size: 11.5pt; color: #0f172a; border-bottom: 1.5px solid #cbd5e1;
      padding-bottom: 4px; margin: 14px 0 8px 0;
    }
    table { width: 100%; border-collapse: collapse; margin-bottom: 10px; }
    th, td { border: 1px solid #cbd5e1; padding: 5px 7px; text-align: left; vertical-align: top; font-size: 8.5pt; }
    th { background: #f1f5f9; color: #334155; font-weight: bold; }
    .kpi-table td { width: 25%; background: #f8fafc; text-align: center; padding: 8px; }
    .kpi-num { font-size: 14pt; font-weight: bold; color: #0284c7; display: block; margin-top: 2px; }
    .badge { padding: 2px 6px; border-radius: 4px; font-size: 7.5pt; font-weight: bold; }
    .ok { background: #d1fae5; color: #047857; }
    .warn { background: #fef3c7; color: #b45309; }
    .err { background: #fee2e2; color: #b91c1c; }
    .chip { display: inline-block; background: #e0f2fe; color: #0369a1; padding: 2px 6px; border-radius: 4px; font-size: 8pt; margin-right: 4px; }
    .mono { font-family: monospace; font-size: 8pt; }
    .muted { color: #64748b; font-style: italic; }
    .box { background: #f8fafc; border: 1px solid #cbd5e1; padding: 8px 10px; margin-bottom: 10px; }
    """

    html_content = f"""
    <div class="banner">
      <h1>PolicyGuard AI — Executive Security &amp; Audit Trail Report</h1>
      <p><b>Tenant Account:</b> {_esc(user_email)} &nbsp;|&nbsp; <b>Generated:</b> {_esc(generated_at)}</p>
      <p><b>Report Verification ID:</b> <span class="mono">{_esc(report_fingerprint)}</span> &nbsp;|&nbsp; <b>Encryption Standard:</b> AES-256-GCM (Tenant AAD)</p>
    </div>

    <h2>1. Portfolio Risk &amp; Privacy Telemetry</h2>
    <table class="kpi-table">
      <tr>
        <td>Encrypted Policies<span class="kpi-num">{_esc(metrics.get('total_documents', 0))}</span></td>
        <td>Avg Portfolio Risk<span class="kpi-num">{_esc(metrics.get('average_risk_score', 0))}/100</span></td>
        <td>High-Risk Alerts (&ge;70)<span class="kpi-num" style="color:#e11d48;">{_esc(metrics.get('high_risk_count', 0))}</span></td>
        <td>PII Items Scrubbed<span class="kpi-num" style="color:#059669;">{_esc(metrics.get('total_pii_redacted', 0))}</span></td>
      </tr>
    </table>
    <div class="box"><b>Pre-LLM PII Scrubbing Breakdown:</b> {pii_rows}</div>

    <h2>2. Active Zero-Trust Defense Layers</h2>
    <table>
      <thead><tr><th style="width:32%;">Security Layer</th><th style="width:12%;">Status</th><th>Implementation Detail</th></tr></thead>
      <tbody>{defense_rows}</tbody>
    </table>

    <h2>3. Encrypted Policy Vault Summary</h2>
    <table>
      <thead><tr><th>Document Name</th><th>Category</th><th>Risk Score</th><th>PII Scrubbed</th><th>SHA-256 Prefix</th></tr></thead>
      <tbody>{doc_rows}</tbody>
    </table>

    <h2>4. Real-Time High-Risk Webhook Configuration &amp; Deliveries</h2>
    <table>
      <thead><tr><th>Webhook Name</th><th>Target URL</th><th>Trigger Threshold</th><th>Status</th></tr></thead>
      <tbody>{webhook_rows}</tbody>
    </table>
    <table>
      <thead><tr><th>Event</th><th>Delivery Status</th><th>HTTP Code</th><th>Risk Score</th><th>Timestamp (UTC)</th></tr></thead>
      <tbody>{delivery_rows}</tbody>
    </table>

    <h2>5. Chronological Security Audit Trail ({len(audit_logs)} Events)</h2>
    <table>
      <thead><tr><th style="width:19%;">Timestamp (UTC)</th><th style="width:18%;">Event Type</th><th style="width:10%;">Status</th><th style="width:15%;">Source IP</th><th>Event Detail</th></tr></thead>
      <tbody>{audit_rows}</tbody>
    </table>
    """

    raw_buf = io.BytesIO()
    writer = pymupdf.DocumentWriter(raw_buf)
    story = pymupdf.Story(html=html_content, user_css=css)
    mediabox = pymupdf.paper_rect("letter")
    content_rect = mediabox + (36, 36, -36, -48)

    more = True
    while more:
        dev = writer.begin_page(mediabox)
        more, _ = story.place(content_rect)
        story.draw(dev)
        writer.end_page()
    writer.close()

    # Stamp clean footer & page numbering on each page
    pdf_doc = pymupdf.open(stream=raw_buf.getvalue(), filetype="pdf")
    total_pages = len(pdf_doc)
    for page_idx, page in enumerate(pdf_doc, start=1):
        footer_y = page.rect.height - 24
        page.draw_line(
            pymupdf.Point(36, footer_y - 8),
            pymupdf.Point(page.rect.width - 36, footer_y - 8),
            color=(0.8, 0.84, 0.88),
            width=0.6,
        )
        page.insert_text(
            pymupdf.Point(36, footer_y),
            f"PolicyGuard AI v3.1 | Report ID: {report_fingerprint} | Confidential",
            fontsize=7.5,
            color=(0.4, 0.45, 0.52),
        )
        page.insert_text(
            pymupdf.Point(page.rect.width - 96, footer_y),
            f"Page {page_idx} of {total_pages}",
            fontsize=7.5,
            color=(0.4, 0.45, 0.52),
        )

    final_bytes = pdf_doc.tobytes(deflate=True)
    pdf_doc.close()
    return final_bytes
