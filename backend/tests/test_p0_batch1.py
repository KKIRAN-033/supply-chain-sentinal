"""Regression tests for P0 Batch 1: P0-03, P0-04, P0-06, P0-10."""
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.security import generate_id, utc_now
from app.db import repositories as repo
from app.db.base import SessionLocal
from app.db.models import Alert, AuditLog, NotificationSetting, Project, Scan, ScanJob
from app.engine.monitoring.notifier import DEFAULT_MIN_SEVERITY, _resolve_org_notification_config, requeue_skipped_notifications
from main import app


def test_p0_03_create_scan_with_job_is_atomic():
    db = SessionLocal()
    proj_id = generate_id("prj")
    try:
        db.add(
            Project(
                id=proj_id,
                organization_id="org_default",
                name="Atomic Scan Test",
                environment="production",
                criticality="high",
                created_at=utc_now(),
            )
        )
        db.commit()

        scan, job = repo.create_scan_with_job(
            db,
            proj_id,
            raw_content='{"name":"demo","dependencies":{"lodash":"4.17.20"}}',
            input_format="package_json",
            sbom_hash="abc123",
            org_id="org_default",
            audit_action="scan_started",
        )
        assert scan.id and job.id
        assert job.scan_id == scan.id
        assert db.query(Scan).filter(Scan.id == scan.id).count() == 1
        assert db.query(ScanJob).filter(ScanJob.scan_id == scan.id).count() == 1
        assert db.query(AuditLog).filter(AuditLog.resource_id == scan.id, AuditLog.action == "scan_started").count() == 1
    finally:
        db.query(AuditLog).filter(AuditLog.resource_type == "scan", AuditLog.details.isnot(None)).delete(synchronize_session=False)
        db.query(ScanJob).filter(ScanJob.project_id == proj_id).delete(synchronize_session=False)
        db.query(Scan).filter(Scan.project_id == proj_id).delete(synchronize_session=False)
        db.query(Project).filter(Project.id == proj_id).delete(synchronize_session=False)
        db.commit()
        db.close()


def test_p0_04_and_p0_06_notification_settings_rbac_masking_and_defaults(admin_headers: dict, analyst_headers: dict, viewer_headers: dict):
    client = TestClient(app)
    db = SessionLocal()
    proj_id = generate_id("prj")
    alert_id = generate_id("alt")
    try:
        # Shared default severity matches across API & notifier
        db.query(NotificationSetting).filter(NotificationSetting.organization_id == "org_default").delete()
        db.commit()
        notifier_cfg = _resolve_org_notification_config(db, "org_default")
        assert notifier_cfg["min_severity"] == DEFAULT_MIN_SEVERITY == "HIGH"

        # Analyst & viewer cannot modify notification settings
        assert client.put("/api/v1/alerts/settings", headers=analyst_headers, json={"enabled": True}).status_code == 403
        assert client.put("/api/v1/alerts/settings", headers=viewer_headers, json={"enabled": True}).status_code == 403

        # Invalid email recipient rejected
        bad = client.put(
            "/api/v1/alerts/settings",
            headers=admin_headers,
            json={"enabled": True, "email_recipients": "not-an-email", "min_severity": "HIGH"},
        )
        assert bad.status_code == 422

        # Seed a SKIPPED_UNCONFIGURED alert to verify requeue on config update
        db.add(
            Project(
                id=proj_id,
                organization_id="org_default",
                name="Notif Test",
                environment="production",
                criticality="high",
                created_at=utc_now(),
            )
        )
        db.flush()
        db.add(
            Alert(
                id=alert_id,
                organization_id="org_default",
                project_id=proj_id,
                component_name="lodash",
                severity="CRITICAL",
                title="Test alert",
                dedup_key=generate_id("dk"),
                status="OPEN",
                notification_status="SKIPPED_UNCONFIGURED",
                notification_attempts=0,
                created_at=utc_now(),
                updated_at=utc_now(),
            )
        )
        db.commit()

        # Admin updates settings successfully
        ok = client.put(
            "/api/v1/alerts/settings",
            headers=admin_headers,
            json={
                "enabled": True,
                "email_recipients": "security-team@example.com",
                "webhook_url": "",
                "min_severity": "HIGH",
                "notify_fix_available": True,
            },
        )
        assert ok.status_code == 200, ok.text
        assert ok.json()["email_recipients"] == "security-team@example.com"

        # Non-admin GET masks email recipients and never exposes raw webhook_url
        v_get = client.get("/api/v1/alerts/settings", headers=viewer_headers)
        assert v_get.status_code == 200
        assert "security-team@example.com" not in v_get.json()["email_recipients"]
        assert "s***@example.com" == v_get.json()["email_recipients"]

        # Requeued SKIPPED_UNCONFIGURED alert is back to PENDING
        db.expire_all()
        alert = db.query(Alert).filter(Alert.id == alert_id).first()
        assert alert.notification_status == "PENDING"

        # Audit log recorded for settings update
        assert db.query(AuditLog).filter(AuditLog.action == "notification_settings_updated").count() >= 1

        # Analyst cannot call manual retry endpoint
        assert client.post(f"/api/v1/alerts/{alert_id}/retry-notification", headers=analyst_headers).status_code == 403
    finally:
        db.query(Alert).filter(Alert.id == alert_id).delete()
        db.query(Project).filter(Project.id == proj_id).delete()
        db.query(NotificationSetting).filter(NotificationSetting.organization_id == "org_default").delete()
        db.query(AuditLog).filter(AuditLog.action == "notification_settings_updated").delete()
        db.commit()
        db.close()


def test_p0_10_readiness_fails_when_started_worker_dies(monkeypatch):
    client = TestClient(app)
    monkeypatch.setattr(settings, "ENABLE_BACKGROUND_WORKER", True)
    with patch("main.scan_worker.get_status", return_value={"worker_alive": False, "intel_scheduler_alive": False, "started_at": "2026-01-01T00:00:00Z"}):
        resp = client.get("/health/ready")
    assert resp.status_code == 503
    body = resp.json()
    assert body["status"] == "not_ready"
    assert body["checks"]["worker"] is False
    assert body["checks"]["queue_metrics"] is True
