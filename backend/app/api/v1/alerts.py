"""Persistent Security Alerts API (ISS-19 / ISS-32)."""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.security import assert_org_access, get_current_principal, require_roles, utc_now
from app.db.base import get_db
from app.db.models import Alert

router = APIRouter(prefix="/alerts", tags=["alerts"])

_VALID_ALERT_STATUSES = {"OPEN", "ACKNOWLEDGED", "RESOLVED"}


class AlertStatusUpdateRequest(BaseModel):
    status: str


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
        "last_notified_at": str(a.last_notified_at) if a.last_notified_at else None,
        "created_at": str(a.created_at) if a.created_at else None,
        "updated_at": str(a.updated_at) if a.updated_at else None,
    }


@router.get("")
def list_alerts(
    project_id: Optional[str] = None,
    status: Optional[str] = None,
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
