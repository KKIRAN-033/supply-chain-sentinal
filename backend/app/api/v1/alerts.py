"""Persistent Security Alerts API (ISS-19 / ISS-32)."""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.security import assert_org_access, generate_id, get_current_principal, require_roles, utc_now
from app.db.base import get_db
from app.db.models import Alert, NotificationSetting
from app.engine.intelligence.http_client import validate_intelligence_url
from app.engine.monitoring.notifier import (
    DEFAULT_MIN_SEVERITY,
    dispatch_alert_notification,
    requeue_skipped_notifications,
)
from app.db import repositories as repo

router = APIRouter(prefix="/alerts", tags=["alerts"])

_VALID_ALERT_STATUSES = {"OPEN", "ACKNOWLEDGED", "RESOLVED"}
_VALID_MIN_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
import re as _re

_SIMPLE_EMAIL_RE = _re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")


class AlertStatusUpdateRequest(BaseModel):
    status: str


class NotificationSettingsRequest(BaseModel):
    enabled: bool = True
    email_recipients: Optional[str] = None
    webhook_url: Optional[str] = None
    min_severity: str = DEFAULT_MIN_SEVERITY
    notify_fix_available: bool = True


def _mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    if not domain:
        return "***"
    prefix = local[:1] if local else ""
    return f"{prefix}***@{domain}"


def _serialize_notification_settings(
    row: Optional[NotificationSetting],
    org_id: str,
    *,
    include_destinations: bool = False,
) -> dict:
    if row is None:
        return {
            "organization_id": org_id,
            "enabled": True,
            "email_recipients": "",
            "webhook_url": "",
            "webhook_configured": False,
            "min_severity": DEFAULT_MIN_SEVERITY,
            "notify_fix_available": True,
            "updated_at": None,
            "configured": False,
        }
    raw_emails = [e.strip() for e in (row.email_recipients or "").split(",") if e.strip()]
    masked_emails = ", ".join(_mask_email(e) for e in raw_emails)
    return {
        "organization_id": row.organization_id,
        "enabled": bool(row.enabled),
        "email_recipients": (row.email_recipients or "") if include_destinations else masked_emails,
        "webhook_url": "" if not include_destinations else (row.webhook_url or ""),
        "webhook_configured": bool(row.webhook_url),
        "min_severity": (row.min_severity or DEFAULT_MIN_SEVERITY).upper(),
        "notify_fix_available": bool(row.notify_fix_available),
        "updated_at": str(row.updated_at) if row.updated_at else None,
        "configured": True,
    }


@router.get("/settings")
def get_notification_settings(
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Fetch organization-scoped alert notification preferences (raw destinations admin-only)."""
    org_id = principal["organization_id"]
    is_admin = (principal.get("role") or "").lower() == "admin"
    row = db.query(NotificationSetting).filter(NotificationSetting.organization_id == org_id).first()
    return _serialize_notification_settings(row, org_id, include_destinations=is_admin)


@router.put("/settings")
def update_notification_settings(
    req: NotificationSettingsRequest,
    principal: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """Create or update organization-scoped alert notification preferences (admin-only)."""
    org_id = principal["organization_id"]
    min_sev = (req.min_severity or DEFAULT_MIN_SEVERITY).strip().upper()
    if min_sev not in _VALID_MIN_SEVERITIES:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "INVALID_SEVERITY",
                "message": f"min_severity must be one of {sorted(_VALID_MIN_SEVERITIES)}",
            },
        )
    webhook_clean = (req.webhook_url or "").strip()
    if webhook_clean:
        if len(webhook_clean) > 2048:
            raise HTTPException(
                status_code=422,
                detail={"code": "INVALID_WEBHOOK_URL", "message": "Webhook URL exceeds maximum length."},
            )
        try:
            webhook_clean = validate_intelligence_url(webhook_clean)
        except Exception as exc:
            raise HTTPException(
                status_code=422,
                detail={"code": "INVALID_WEBHOOK_URL", "message": f"Invalid or disallowed webhook URL: {exc}"},
            )
    raw_email_list = [e.strip() for e in (req.email_recipients or "").split(",") if e.strip()]
    if len(raw_email_list) > 25:
        raise HTTPException(
            status_code=422,
            detail={"code": "INVALID_EMAIL_RECIPIENTS", "message": "At most 25 email recipients are allowed."},
        )
    for addr in raw_email_list:
        if len(addr) > 254 or any(ch in addr for ch in ("\r", "\n")) or not _SIMPLE_EMAIL_RE.match(addr):
            raise HTTPException(
                status_code=422,
                detail={"code": "INVALID_EMAIL_RECIPIENTS", "message": "One or more email recipient addresses are invalid."},
            )
    emails_clean = ", ".join(raw_email_list)

    row = db.query(NotificationSetting).filter(NotificationSetting.organization_id == org_id).first()
    now = utc_now()
    if row is None:
        row = NotificationSetting(
            id=generate_id("ntf"),
            organization_id=org_id,
            enabled=bool(req.enabled),
            email_recipients=emails_clean or None,
            webhook_url=webhook_clean or None,
            min_severity=min_sev,
            notify_fix_available=bool(req.notify_fix_available),
            updated_at=now,
        )
        db.add(row)
    else:
        row.enabled = bool(req.enabled)
        row.email_recipients = emails_clean or None
        row.webhook_url = webhook_clean or None
        row.min_severity = min_sev
        row.notify_fix_available = bool(req.notify_fix_available)
        row.updated_at = now
    db.commit()
    db.refresh(row)

    repo.save_audit_event(
        db,
        "notification_settings_updated",
        "notification_setting",
        row.id,
        {
            "enabled": bool(row.enabled),
            "min_severity": row.min_severity,
            "notify_fix_available": bool(row.notify_fix_available),
            "webhook_configured": bool(row.webhook_url),
            "recipient_count": len(raw_email_list),
        },
        org_id=org_id,
        user_id=principal["id"],
    )
    if row.enabled and (row.webhook_url or row.email_recipients):
        requeue_skipped_notifications(db, org_id)

    return _serialize_notification_settings(row, org_id, include_destinations=True)


@router.post("/match-now")
def trigger_advisory_match_now(
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Run advisory-to-project matching immediately for the caller's organization only."""
    from app.engine.monitoring.service import MonitoringService

    return MonitoringService.match_advisories_against_projects(
        db,
        dispatch_notifications=True,
        organization_id=principal["organization_id"],
    )


def _serialize_alert(a: Alert) -> dict:
    return {
        "id": a.id,
        "organization_id": a.organization_id,
        "project_id": a.project_id,
        "scan_id": a.scan_id,
        "advisory_id": a.advisory_id,
        "cve_id": a.cve_id,
        "component_purl": a.component_purl,
        "component_name": a.component_name,
        "severity": a.severity,
        "title": a.title,
        "description": a.description,
        "status": a.status,
        "notification_status": a.notification_status,
        "notification_attempts": a.notification_attempts,
        "notification_error": a.notification_error,
        "last_notified_at": str(a.last_notified_at) if a.last_notified_at else None,
        "created_at": str(a.created_at) if a.created_at else None,
        "updated_at": str(a.updated_at) if a.updated_at else None,
    }


@router.get("")
def list_alerts(
    project_id: Optional[str] = None,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=500),
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """List persistent alerts strictly scoped to the caller's organization."""
    q = db.query(Alert).filter(Alert.organization_id == principal["organization_id"])
    if project_id:
        q = q.filter(Alert.project_id == project_id)
    if status:
        q = q.filter(Alert.status == status.strip().upper())
    if severity:
        q = q.filter(Alert.severity == severity.strip().upper())
    rows = q.order_by(Alert.created_at.desc(), Alert.id.desc()).limit(limit).all()
    return [_serialize_alert(r) for r in rows]


@router.patch("/{alert_id}")
def update_alert_status(
    alert_id: str,
    req: AlertStatusUpdateRequest,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Acknowledge or resolve a persistent alert inside the caller's organization."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail={"code": "ALERT_NOT_FOUND", "message": "Alert not found"})
    assert_org_access(principal, alert.organization_id)
    new_status = (req.status or "").strip().upper()
    if new_status not in _VALID_ALERT_STATUSES:
        raise HTTPException(
            status_code=422,
            detail={"code": "INVALID_STATUS", "message": f"Status must be one of {sorted(_VALID_ALERT_STATUSES)}"},
        )
    alert.status = new_status
    alert.updated_at = utc_now()
    db.commit()
    db.refresh(alert)
    return _serialize_alert(alert)


@router.post("/{alert_id}/retry-notification")
def retry_alert_notification(
    alert_id: str,
    principal: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """Manually requeue and dispatch notification for an alert in the caller's organization (admin-only)."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail={"code": "ALERT_NOT_FOUND", "message": "Alert not found"})
    assert_org_access(principal, alert.organization_id)
    if alert.notification_status == "SENT":
        return {"alert_id": alert.id, "notification_status": "SENT", "retried": False}
    alert.notification_status = "PENDING"
    alert.notification_attempts = 0
    alert.notification_error = None
    alert.updated_at = utc_now()
    db.commit()
    status = dispatch_alert_notification(db, alert)
    db.refresh(alert)
    return {"alert_id": alert.id, "notification_status": status, "retried": True}
