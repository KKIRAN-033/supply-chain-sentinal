"""Idempotent Alert Notification Dispatcher (ISS-19 / ISS-32).

Supports optional configured webhook (HTTPS SCS_ALERT_WEBHOOK_URL) and SMTP email
(SCS_SMTP_HOST). Never fabricates successful delivery when unconfigured.
"""
import logging
import os
import smtplib
from email.message import EmailMessage
from typing import Optional

import httpx
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.db.models import Alert
from app.engine.intelligence.http_client import create_pinned_http_client, validate_intelligence_url

logger = logging.getLogger(__name__)


def dispatch_alert_notification(db: Session, alert: Alert, *, max_attempts: int = 3) -> str:
    """Dispatch notification for an OPEN persistent alert idempotently (atomic CAS claim).

    Returns resulting notification_status: SENT | SKIPPED_UNCONFIGURED | SKIPPED_IN_PROGRESS | FAILED.
    """
    if alert.notification_status == "SENT":
        return "SENT"
    if (alert.notification_attempts or 0) >= max_attempts:
        return alert.notification_status

    webhook_url = (os.environ.get("SCS_ALERT_WEBHOOK_URL") or "").strip()
    smtp_host = (os.environ.get("SCS_SMTP_HOST") or "").strip()
    smtp_to = (os.environ.get("SCS_ALERT_EMAIL_TO") or "").strip()
    smtp_from = (os.environ.get("SCS_ALERT_EMAIL_FROM") or "sentinel@localhost").strip()

    if not webhook_url and not (smtp_host and smtp_to):
        alert.notification_status = "SKIPPED_UNCONFIGURED"
        alert.notification_error = "No notification channel configured (set SCS_ALERT_WEBHOOK_URL or SCS_SMTP_HOST + SCS_ALERT_EMAIL_TO)."
        alert.updated_at = utc_now()
        db.commit()
        return "SKIPPED_UNCONFIGURED"

    # Atomic compare-and-set so concurrent workers cannot dispatch duplicate notifications
    claim_res = db.execute(
        update(Alert)
        .where(
            Alert.id == alert.id,
            Alert.notification_status.in_(("PENDING", "FAILED")),
            Alert.notification_attempts < max_attempts,
        )
        .values(
            notification_status="SENDING",
            notification_attempts=Alert.notification_attempts + 1,
            updated_at=utc_now(),
        )
    )
    db.commit()
    if (claim_res.rowcount or 0) != 1:
        db.refresh(alert)
        return alert.notification_status if alert.notification_status != "SENDING" else "SKIPPED_IN_PROGRESS"
    db.refresh(alert)

    errors: list[str] = []
    sent_any = False

    if webhook_url:
        try:
            safe_url = validate_intelligence_url(webhook_url)
            payload = {
                "alert_id": alert.id,
                "organization_id": alert.organization_id,
                "project_id": alert.project_id,
                "cve_id": alert.cve_id,
                "component_purl": alert.component_purl,
                "severity": alert.severity,
                "title": alert.title,
                "status": alert.status,
                "dedup_key": alert.dedup_key,
            }
            with create_pinned_http_client(timeout=5.0, follow_redirects=False) as client:
                resp = client.post(safe_url, json=payload)
            if 200 <= resp.status_code < 300:
                sent_any = True
            else:
                errors.append(f"webhook_http_{resp.status_code}")
        except Exception as exc:
            errors.append(f"webhook_{type(exc).__name__}")

    if smtp_host and smtp_to:
        try:
            port = int(os.environ.get("SCS_SMTP_PORT", "587"))
            msg = EmailMessage()
            msg["Subject"] = f"[Supply-Chain Sentinel] {alert.severity}: {alert.title}"
            msg["From"] = smtp_from
            msg["To"] = smtp_to
            msg.set_content(
                f"Alert ID: {alert.id}\n"
                f"Project: {alert.project_id}\n"
                f"Severity: {alert.severity}\n"
                f"CVE: {alert.cve_id or 'N/A'}\n"
                f"Component: {alert.component_purl or alert.component_name or 'N/A'}\n\n"
                f"{alert.description or alert.title}\n"
            )
            with smtplib.SMTP(smtp_host, port, timeout=5.0) as server:
                if os.environ.get("SCS_SMTP_USE_TLS", "true").lower() == "true":
                    server.starttls()
                user = os.environ.get("SCS_SMTP_USER")
                pw = os.environ.get("SCS_SMTP_PASSWORD")
                if user and pw:
                    server.login(user, pw)
                server.send_message(msg)
            sent_any = True
        except Exception as exc:
            errors.append(f"smtp_{type(exc).__name__}")

    now = utc_now()
    if sent_any and not errors:
        alert.notification_status = "SENT"
        alert.last_notified_at = now
        alert.notification_error = None
    elif sent_any:
        alert.notification_status = "SENT"
        alert.last_notified_at = now
        alert.notification_error = "; ".join(errors)[:500]
    else:
        alert.notification_status = "FAILED"
        alert.notification_error = "; ".join(errors)[:500] or "delivery_failed"
    alert.updated_at = now
    db.commit()
    return alert.notification_status
