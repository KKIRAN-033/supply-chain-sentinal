"""Idempotent Alert Notification Dispatcher (ISS-19 / ISS-32).

Supports optional configured webhook (HTTPS SCS_ALERT_WEBHOOK_URL) and SMTP email
(SCS_SMTP_HOST). Never fabricates successful delivery when unconfigured.
"""
import logging
import os
import smtplib
from datetime import timedelta
from email.message import EmailMessage
from typing import Optional

import httpx
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import utc_now
from app.db.models import Alert, NotificationSetting, Project
from app.engine.intelligence.http_client import create_pinned_http_client, validate_intelligence_url

logger = logging.getLogger(__name__)

DEFAULT_MIN_SEVERITY = "HIGH"

_SEVERITY_RANK = {
    "UNKNOWN": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _cfg(env_name: str, settings_attr: str, default: str = "") -> str:
    """Resolve notification config honoring runtime env overrides first, then central Settings."""
    env_val = os.environ.get(env_name)
    if env_val is not None:
        return env_val.strip()
    s_val = getattr(settings, settings_attr, None)
    if s_val is None:
        return default
    return str(s_val).strip()


def _resolve_org_notification_config(db: Session, org_id: str) -> dict:
    """Resolve effective notification channels: org DB settings take precedence over env/Settings."""
    org_setting = (
        db.query(NotificationSetting)
        .filter(NotificationSetting.organization_id == org_id)
        .first()
    )
    if org_setting is not None:
        if not org_setting.enabled:
            return {"enabled": False, "webhook_url": "", "smtp_to": "", "min_severity": org_setting.min_severity}
        webhook_url = (org_setting.webhook_url or "").strip() or _cfg("SCS_ALERT_WEBHOOK_URL", "ALERT_WEBHOOK_URL")
        smtp_to = (org_setting.email_recipients or "").strip() or _cfg("SCS_ALERT_EMAIL_TO", "ALERT_EMAIL_TO")
        return {
            "enabled": True,
            "webhook_url": webhook_url,
            "smtp_to": smtp_to,
            "min_severity": (org_setting.min_severity or DEFAULT_MIN_SEVERITY).upper(),
        }
    return {
        "enabled": True,
        "webhook_url": _cfg("SCS_ALERT_WEBHOOK_URL", "ALERT_WEBHOOK_URL"),
        "smtp_to": _cfg("SCS_ALERT_EMAIL_TO", "ALERT_EMAIL_TO"),
        "min_severity": DEFAULT_MIN_SEVERITY,
    }


def dispatch_alert_notification(db: Session, alert: Alert, *, max_attempts: Optional[int] = None) -> str:
    """Dispatch notification for an OPEN persistent alert idempotently (atomic CAS claim).

    Returns resulting notification_status: SENT | SKIPPED_UNCONFIGURED | SKIPPED_FILTERED | SKIPPED_IN_PROGRESS | FAILED.
    """
    attempts_limit = int(
        max_attempts if max_attempts is not None else getattr(settings, "ALERT_NOTIFICATION_MAX_ATTEMPTS", 3)
    )
    if alert.notification_status == "SENT":
        return "SENT"
    if (alert.notification_attempts or 0) >= attempts_limit:
        return alert.notification_status

    org_cfg = _resolve_org_notification_config(db, alert.organization_id)
    if not org_cfg["enabled"]:
        alert.notification_status = "SKIPPED_FILTERED"
        alert.notification_error = "Notifications disabled for this organization."
        alert.updated_at = utc_now()
        db.commit()
        return "SKIPPED_FILTERED"

    alert_rank = _SEVERITY_RANK.get((alert.severity or "UNKNOWN").upper(), 0)
    min_rank = _SEVERITY_RANK.get(org_cfg["min_severity"], 1)
    if alert_rank < min_rank:
        alert.notification_status = "SKIPPED_FILTERED"
        alert.notification_error = f"Alert severity {alert.severity} below org threshold {org_cfg['min_severity']}."
        alert.updated_at = utc_now()
        db.commit()
        return "SKIPPED_FILTERED"

    webhook_url = org_cfg["webhook_url"]
    smtp_host = _cfg("SCS_SMTP_HOST", "SMTP_HOST")
    smtp_to = org_cfg["smtp_to"]
    smtp_from = _cfg("SCS_ALERT_EMAIL_FROM", "ALERT_EMAIL_FROM", "sentinel@localhost") or "sentinel@localhost"
    frontend_url = _cfg("SCS_FRONTEND_URL", "FRONTEND_URL").rstrip("/")
    dashboard_link = f"{frontend_url}/alerts?project_id={alert.project_id}" if frontend_url else ""

    if not webhook_url and not (smtp_host and smtp_to):
        alert.notification_status = "SKIPPED_UNCONFIGURED"
        alert.notification_error = "No notification channel configured (set Webhook/Email in Settings or SCS_SMTP_HOST)."
        alert.updated_at = utc_now()
        db.commit()
        return "SKIPPED_UNCONFIGURED"

    proj = db.query(Project).filter(Project.id == alert.project_id).first()
    project_name = proj.name if proj and proj.name else alert.project_id

    # Atomic compare-and-set so concurrent workers cannot dispatch duplicate notifications
    claim_res = db.execute(
        update(Alert)
        .where(
            Alert.id == alert.id,
            Alert.notification_status.in_(("PENDING", "FAILED")),
            Alert.notification_attempts < attempts_limit,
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
                "project_name": project_name,
                "cve_id": alert.cve_id,
                "component_name": alert.component_name,
                "component_purl": alert.component_purl,
                "severity": alert.severity,
                "title": alert.title,
                "description": alert.description,
                "status": alert.status,
                "dedup_key": alert.dedup_key,
            }
            if dashboard_link:
                payload["dashboard_url"] = dashboard_link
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
            port = int(_cfg("SCS_SMTP_PORT", "SMTP_PORT", "587") or "587")
            recipients = [r.strip() for r in smtp_to.split(",") if r.strip()]
            msg = EmailMessage()
            msg["Subject"] = f"[Supply-Chain Sentinel] {alert.severity} Security Alert — {project_name}"
            msg["From"] = smtp_from
            msg["To"] = ", ".join(recipients)
            body_lines = [
                "Hello Developer,",
                "",
                "A security vulnerability affects a dependency used in your registered project.",
                "",
                f"- Project: {project_name} ({alert.project_id})",
                f"- Package: {alert.component_name or 'N/A'}",
                f"- Component PURL: {alert.component_purl or 'N/A'}",
                f"- Vulnerability: {alert.cve_id or alert.advisory_id or 'N/A'}",
                f"- Severity: {alert.severity}",
                f"- Alert ID: {alert.id}",
                "",
                alert.description or alert.title,
            ]
            if dashboard_link:
                body_lines.extend(["", f"View & remediate in dashboard: {dashboard_link}"])
            msg.set_content("\n".join(body_lines) + "\n")
            with smtplib.SMTP(smtp_host, port, timeout=5.0) as server:
                if _cfg("SCS_SMTP_USE_TLS", "SMTP_USE_TLS", "true").lower() == "true":
                    server.starttls()
                user = _cfg("SCS_SMTP_USER", "SMTP_USER")
                pw = _cfg("SCS_SMTP_PASSWORD", "SMTP_PASSWORD")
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
        # Partial multi-channel failure (P0-05): mark FAILED so failed channel is not silently dropped
        alert.notification_status = "FAILED"
        alert.last_notified_at = now
        alert.notification_error = ("partial_delivery: " + "; ".join(errors))[:500]
    else:
        alert.notification_status = "FAILED"
        alert.notification_error = "; ".join(errors)[:500] or "delivery_failed"
    alert.updated_at = now
    db.commit()
    return alert.notification_status


def recover_and_retry_notifications(
    db: Session,
    *,
    max_attempts: Optional[int] = None,
    stale_sending_seconds: Optional[int] = None,
    limit: int = 50,
) -> dict:
    """Recover stale SENDING alerts and retry PENDING/FAILED notifications safely."""
    attempts_limit = max(
        1,
        int(max_attempts if max_attempts is not None else getattr(settings, "ALERT_NOTIFICATION_MAX_ATTEMPTS", 3)),
    )
    stale_secs = max(
        30,
        int(
            stale_sending_seconds
            if stale_sending_seconds is not None
            else getattr(settings, "ALERT_SENDING_STALE_SECONDS", 300)
        ),
    )
    now = utc_now()
    stale_cutoff = now - timedelta(seconds=stale_secs)

    # 1. Recover alerts stuck in SENDING after worker crash/restart
    recover_res = db.execute(
        update(Alert)
        .where(Alert.notification_status == "SENDING", Alert.updated_at < stale_cutoff)
        .values(
            notification_status="FAILED",
            notification_error="stale_sending_recovered",
            updated_at=now,
        )
    )
    db.commit()
    recovered = int(recover_res.rowcount or 0)

    # 2. Retry eligible PENDING/FAILED alerts on OPEN alerts
    candidates = (
        db.query(Alert)
        .filter(
            Alert.status == "OPEN",
            Alert.notification_status.in_(("PENDING", "FAILED")),
            Alert.notification_attempts < attempts_limit,
        )
        .order_by(Alert.updated_at.asc(), Alert.id.asc())
        .limit(max(1, min(limit, 200)))
        .all()
    )
    counts: dict[str, int] = {}
    for alert in candidates:
        status = dispatch_alert_notification(db, alert, max_attempts=attempts_limit)
        counts[status] = counts.get(status, 0) + 1

    return {
        "recovered_stale_sending": recovered,
        "retried": len(candidates),
        "results": counts,
    }


def requeue_skipped_notifications(db: Session, org_id: str) -> int:
    """Reset SKIPPED_UNCONFIGURED / SKIPPED_FILTERED OPEN alerts back to PENDING after org config change."""
    res = db.execute(
        update(Alert)
        .where(
            Alert.organization_id == org_id,
            Alert.status == "OPEN",
            Alert.notification_status.in_(("SKIPPED_UNCONFIGURED", "SKIPPED_FILTERED")),
        )
        .values(
            notification_status="PENDING",
            notification_attempts=0,
            notification_error=None,
            updated_at=utc_now(),
        )
    )
    db.commit()
    return int(res.rowcount or 0)
