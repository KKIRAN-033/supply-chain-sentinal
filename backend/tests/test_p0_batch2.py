"""Regression tests for P0 Batch 2: P0-02, P0-05, P0-07, P0-08."""
import hashlib
import hmac
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.security import generate_id, utc_now
from app.db.base import SessionLocal
from app.db.models import Alert, AuditLog, Component, NotificationSetting, Project, Scan, VulnerabilityAdvisory, WebhookDelivery
from app.engine.monitoring.notifier import dispatch_alert_notification
from app.engine.monitoring.service import MonitoringService
from app.engine.rules.vulnerability import analyze_vulnerabilities
from app.schemas.components import CanonicalComponent
from main import app


def test_p0_08_unknown_severity_preserved_in_evidence():
    comp = CanonicalComponent(
        component_id="pkg:npm/demo@1.0.0",
        name="demo",
        version="1.0.0",
        ecosystem="npm",
        purl="pkg:npm/demo@1.0.0",
        scope="runtime",
        is_direct=True,
    )
    vuln = SimpleNamespace(
        cve_id="CVE-2026-88888",
        source="osv",
        title="Unknown severity advisory",
        description="Upstream did not publish severity yet.",
        severity="UNKNOWN",
        cvss_score=None,
        is_kev=False,
        exploitability=None,
        fixed_versions=[],
        affected_versions=["1.0.0"],
    )
    fake_provider = MagicMock()
    fake_provider.provider_name = "osv"
    fake_provider.query_package.return_value = SimpleNamespace(status="OK", records=[vuln], error=None)

    findings = analyze_vulnerabilities([comp], [fake_provider])
    assert len(findings) == 1
    f = findings[0]
    assert f["severity"] == "UNKNOWN"
    assert f["evidence"]["upstream_severity"] == "UNKNOWN"
    assert f["evidence"]["risk_fallback_applied"] is True
    assert f["score"] > 0  # conservative risk contribution still calculated


def test_p0_05_partial_multi_channel_failure_stays_failed():
    db = SessionLocal()
    proj_id = generate_id("prj")
    alert_id = generate_id("alt")
    try:
        db.add(Project(id=proj_id, organization_id="org_default", name="Partial Ch", environment="production", criticality="high", created_at=utc_now()))
        db.flush()
        alert = Alert(
            id=alert_id,
            organization_id="org_default",
            project_id=proj_id,
            component_name="lodash",
            severity="CRITICAL",
            title="Test partial failure",
            dedup_key=generate_id("dk"),
            status="OPEN",
            notification_status="PENDING",
            notification_attempts=0,
            created_at=utc_now(),
            updated_at=utc_now(),
        )
        db.add(alert)
        db.commit()

        mock_resp = MagicMock(status_code=502)
        mock_client = MagicMock()
        mock_client.__enter__.return_value.post.return_value = mock_resp

        mock_smtp = MagicMock()
        with (
            patch.dict(
                "os.environ",
                {
                    "SCS_ALERT_WEBHOOK_URL": "https://hooks.example.com/alert",
                    "SCS_SMTP_HOST": "smtp.example.com",
                    "SCS_ALERT_EMAIL_TO": "sec@example.com",
                },
                clear=False,
            ),
            patch("app.engine.monitoring.notifier.validate_intelligence_url", return_value="https://hooks.example.com/alert"),
            patch("app.engine.monitoring.notifier.create_pinned_http_client", return_value=mock_client),
            patch("app.engine.monitoring.notifier.smtplib.SMTP", return_value=mock_smtp),
        ):
            result = dispatch_alert_notification(db, alert)

        assert result == "FAILED"
        db.refresh(alert)
        assert alert.notification_status == "FAILED"
        assert "partial_delivery:" in (alert.notification_error or "")
        assert "webhook_http_502" in (alert.notification_error or "")
    finally:
        db.query(Alert).filter(Alert.id == alert_id).delete()
        db.query(Project).filter(Project.id == proj_id).delete()
        db.query(NotificationSetting).filter(NotificationSetting.organization_id == "org_default").delete()
        db.commit()
        db.close()


def test_p0_07_alerts_auto_resolve_on_withdrawn_or_fixed_scan():
    db = SessionLocal()
    proj_id = generate_id("prj")
    old_scan_id = generate_id("scn")
    new_scan_id = generate_id("scn")
    adv_withdrawn_id = generate_id("adv")
    alert_fixed_id = generate_id("alt")
    alert_withdrawn_id = generate_id("alt")
    try:
        db.add(Project(id=proj_id, organization_id="org_default", name="AutoRes App", environment="production", criticality="high", created_at=utc_now()))
        db.flush()
        db.add(Scan(id=old_scan_id, project_id=proj_id, status="COMPLETED", completed_at=utc_now(), created_at=utc_now()))
        db.add(Scan(id=new_scan_id, project_id=proj_id, status="COMPLETED", completed_at=utc_now(), created_at=utc_now()))
        db.flush()
        # Newer scan only has upgraded package 2.0.0
        db.add(Component(id=generate_id("cmp"), scan_id=new_scan_id, purl="pkg:npm/auto-res-pkg@2.0.0", ecosystem="npm", name="auto-res-pkg", version="2.0.0", scope="runtime", is_direct=True))
        db.add(
            VulnerabilityAdvisory(
                id=adv_withdrawn_id,
                source="osv",
                source_advisory_id="GHSA-withdrawn-test-001",
                ecosystem="npm",
                package_name="auto-res-pkg",
                severity="HIGH",
                title="Withdrawn advisory",
                affected_versions=["2.0.0"],
                affected_ranges=[],
                fixed_versions=[],
                advisory_status="WITHDRAWN",
            )
        )
        # Old alert on 1.0.0 (no longer in latest scan)
        db.add(
            Alert(
                id=alert_fixed_id,
                organization_id="org_default",
                project_id=proj_id,
                scan_id=old_scan_id,
                advisory_id="GHSA-active-001",
                component_purl="pkg:npm/auto-res-pkg@1.0.0",
                component_name="auto-res-pkg",
                severity="HIGH",
                title="Old version alert",
                dedup_key=generate_id("dk"),
                status="OPEN",
                notification_status="SENT",
                created_at=utc_now(),
                updated_at=utc_now(),
            )
        )
        # Alert tied to withdrawn advisory
        db.add(
            Alert(
                id=alert_withdrawn_id,
                organization_id="org_default",
                project_id=proj_id,
                scan_id=new_scan_id,
                advisory_id="GHSA-withdrawn-test-001",
                component_purl="pkg:npm/auto-res-pkg@2.0.0",
                component_name="auto-res-pkg",
                severity="HIGH",
                title="Withdrawn adv alert",
                dedup_key=generate_id("dk"),
                status="OPEN",
                notification_status="SENT",
                created_at=utc_now(),
                updated_at=utc_now(),
            )
        )
        db.commit()

        res = MonitoringService.match_advisories_against_projects(db, dispatch_notifications=False, organization_id="org_default")
        assert res["resolved"] >= 2

        db.expire_all()
        assert db.query(Alert).filter(Alert.id == alert_fixed_id).first().status == "RESOLVED"
        assert db.query(Alert).filter(Alert.id == alert_withdrawn_id).first().status == "RESOLVED"
        assert db.query(AuditLog).filter(AuditLog.action == "advisory_alert_auto_resolved", AuditLog.resource_id == alert_fixed_id).count() == 1
    finally:
        db.query(AuditLog).filter(AuditLog.action == "advisory_alert_auto_resolved", AuditLog.resource_id.in_([alert_fixed_id, alert_withdrawn_id])).delete(synchronize_session=False)
        db.query(Alert).filter(Alert.id.in_([alert_fixed_id, alert_withdrawn_id])).delete(synchronize_session=False)
        db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.id == adv_withdrawn_id).delete()
        db.query(Component).filter(Component.scan_id.in_([old_scan_id, new_scan_id])).delete(synchronize_session=False)
        db.query(Scan).filter(Scan.id.in_([old_scan_id, new_scan_id])).delete(synchronize_session=False)
        db.query(Project).filter(Project.id == proj_id).delete()
        db.commit()
        db.close()


def test_p0_02_failed_webhook_fetch_does_not_poison_delivery_id(monkeypatch):
    client = TestClient(app)
    db = SessionLocal()
    proj_id = generate_id("prj")
    delivery_id = f"dlv-{generate_id('t')}"
    secret = "whsec_p0_02_retry_test_secret"
    monkeypatch.setattr(settings, "WEBHOOK_SECRET", secret)
    try:
        db.add(
            Project(
                id=proj_id,
                organization_id="org_default",
                name="Retry Webhook App",
                repo_url="https://github.com/acme/p0-02-retry",
                environment="production",
                criticality="high",
                created_at=utc_now(),
            )
        )
        db.commit()

        payload = {
            "ref": "refs/heads/main",
            "after": "a" * 40,
            "repository": {"full_name": "acme/p0-02-retry", "html_url": "https://github.com/acme/p0-02-retry"},
        }
        raw = json.dumps(payload).encode("utf-8")
        sig = "sha256=" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        headers = {
            "X-GitHub-Event": "push",
            "X-GitHub-Delivery": delivery_id,
            "X-Hub-Signature-256": sig,
            "Content-Type": "application/json",
        }

        from app.api.v1.projects import UpstreamManifestError

        with patch(
            "app.api.v1.webhooks._fetch_manifests_for_repo_url",
            side_effect=UpstreamManifestError("MANIFEST_FETCH_FAILED", 502, "transient timeout"),
        ):
            r1 = client.post("/api/v1/webhooks/github", content=raw, headers=headers)
        assert r1.status_code == 502
        # Delivery ID MUST NOT be permanently burned on a failed upstream fetch
        assert db.query(WebhookDelivery).filter(WebhookDelivery.delivery_id == delivery_id).first() is None
    finally:
        db.query(WebhookDelivery).filter(WebhookDelivery.delivery_id == delivery_id).delete()
        db.query(AuditLog).filter(AuditLog.resource_id == proj_id).delete()
        db.query(Project).filter(Project.id == proj_id).delete()
        db.commit()
        db.close()
