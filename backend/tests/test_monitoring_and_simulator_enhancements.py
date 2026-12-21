"""Regression tests for notification recovery/retry, dashboard links, and What-If enhancements."""
from datetime import timedelta
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.core.security import generate_id, utc_now
from app.db.base import SessionLocal
from app.db.models import Alert, Component, Finding, Project, Scan
from app.engine.monitoring.notifier import recover_and_retry_notifications
from main import app


def test_recover_and_retry_stale_sending_alert_with_dashboard_link(monkeypatch):
    """Stale SENDING alert is recovered to FAILED and retried with dashboard link in webhook payload."""
    monkeypatch.setenv("SCS_ALERT_WEBHOOK_URL", "https://hooks.example.com/alert")
    monkeypatch.setenv("SCS_FRONTEND_URL", "https://sentinel.example.com")

    db = SessionLocal()
    proj_id = generate_id("prj")
    alt_id = generate_id("alt")
    try:
        proj = Project(
            id=proj_id,
            organization_id="org_default",
            name="NotifTestProj",
            environment="production",
            criticality="high",
            created_at=utc_now(),
        )
        db.add(proj)
        db.flush()

        stale_ts = utc_now() - timedelta(seconds=600)
        alert = Alert(
            id=alt_id,
            organization_id="org_default",
            project_id=proj_id,
            cve_id="CVE-2099-0001",
            component_purl="pkg:npm/lodash@4.17.20",
            component_name="lodash",
            severity="CRITICAL",
            title="Stale SENDING alert",
            description="Test alert",
            dedup_key=generate_id("dedup"),
            status="OPEN",
            notification_status="SENDING",
            notification_attempts=1,
            created_at=stale_ts,
            updated_at=stale_ts,
        )
        db.add(alert)
        db.commit()

        captured = {}

        class _FakeResp:
            status_code = 200

        class _FakeClient:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def post(self, url, json=None):
                captured["url"] = url
                captured["json"] = json
                return _FakeResp()

        with (
            patch("app.engine.monitoring.notifier.validate_intelligence_url", return_value="https://hooks.example.com/alert"),
            patch("app.engine.monitoring.notifier.create_pinned_http_client", return_value=_FakeClient()),
        ):
            res = recover_and_retry_notifications(db, max_attempts=3, stale_sending_seconds=300)

        assert res["recovered_stale_sending"] >= 1
        assert res["retried"] >= 1
        assert captured["json"]["dashboard_url"] == f"https://sentinel.example.com/alerts?project_id={proj_id}"

        db.refresh(alert)
        assert alert.notification_status == "SENT"
        assert alert.notification_attempts == 2
        assert alert.notification_error is None
    finally:
        db.query(Alert).filter(Alert.id == alt_id).delete()
        db.query(Project).filter(Project.id == proj_id).delete()
        db.commit()
        db.close()


def test_simulate_returns_policy_transition_and_major_version_warning(admin_headers: dict):
    """What-If simulation exposes original/projected policy and flags major version jumps honestly."""
    db = SessionLocal()
    proj_id = generate_id("prj")
    scan_id = generate_id("scn")
    try:
        proj = Project(
            id=proj_id,
            organization_id="org_default",
            name="SimEnhanceProj",
            environment="production",
            criticality="critical",
            created_at=utc_now(),
        )
        scan = Scan(
            id=scan_id,
            project_id=proj_id,
            status="COMPLETED",
            input_format="package_json",
            overall_score=88.0,
            risk_level="CRITICAL",
            policy_decision="BLOCK",
            created_at=utc_now(),
            completed_at=utc_now(),
        )
        comp = Component(
            id=generate_id("cmp"),
            scan_id=scan_id,
            purl="pkg:npm/example-lib@1.2.0",
            name="example-lib",
            version="1.2.0",
            ecosystem="npm",
            scope="runtime",
            is_direct=True,
            is_pinned=True,
        )
        finding = Finding(
            id=generate_id("fnd"),
            scan_id=scan_id,
            component_purl="pkg:npm/example-lib@1.2.0",
            component_name="example-lib",
            category="VULNERABILITY",
            severity="CRITICAL",
            score=92.0,
            confidence=0.95,
            cve_id="CVE-2099-1111",
            title="Critical flaw in example-lib",
            evidence={
                "source": "osv",
                "ecosystem": "npm",
                "affected_versions": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "fixed_versions": ["2.0.0"],
            },
        )
        db.add_all([proj, scan, comp, finding])
        db.commit()

        client = TestClient(app)
        resp = client.post(
            f"/api/v1/scans/{scan_id}/simulate",
            headers=admin_headers,
            json={
                "action": "upgrade",
                "component_purl": "pkg:npm/example-lib@1.2.0",
                "target_version": "2.0.0",
            },
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["original_policy_decision"] == "BLOCK"
        assert data["projected_policy_decision"] == "ALLOW"
        assert data["compatibility_status"] == "UNKNOWN"
        codes = [w["code"] for w in data["compatibility_warnings"]]
        assert "MAJOR_VERSION_JUMP" in codes
        assert "TRANSITIVE_COMPATIBILITY_UNKNOWN" in codes
    finally:
        db.query(Finding).filter(Finding.scan_id == scan_id).delete()
        db.query(Component).filter(Component.scan_id == scan_id).delete()
        db.query(Scan).filter(Scan.id == scan_id).delete()
        db.query(Project).filter(Project.id == proj_id).delete()
        db.commit()
        db.close()


def test_notification_settings_api_and_batch_simulation(admin_headers: dict):
    """Per-org notification settings API validates SSRF URLs and batch What-If returns blockers + policy drop."""
    from app.db.models import NotificationSetting

    client = TestClient(app)

    # Reject internal SSRF webhook URL
    bad_resp = client.put(
        "/api/v1/alerts/settings",
        headers=admin_headers,
        json={
            "enabled": True,
            "email_recipients": "sec@example.com",
            "webhook_url": "http://127.0.0.1:9999/internal",
            "min_severity": "HIGH",
            "notify_fix_available": True,
        },
    )
    assert bad_resp.status_code == 422

    # Save valid org-scoped notification settings
    with patch("app.api.v1.alerts.validate_intelligence_url", return_value="https://hooks.example.com/sentinel"):
        ok_resp = client.put(
            "/api/v1/alerts/settings",
            headers=admin_headers,
            json={
                "enabled": True,
                "email_recipients": "sec@example.com, ops@example.com",
                "webhook_url": "https://hooks.example.com/sentinel",
                "min_severity": "CRITICAL",
                "notify_fix_available": True,
            },
        )
    assert ok_resp.status_code == 200, ok_resp.text
    saved = ok_resp.json()
    assert saved["min_severity"] == "CRITICAL"
    assert saved["configured"] is True
    assert "sec@example.com" in saved["email_recipients"]

    get_resp = client.get("/api/v1/alerts/settings", headers=admin_headers)
    assert get_resp.status_code == 200
    assert get_resp.json()["min_severity"] == "CRITICAL"

    # Verify batch What-If simulation drops BLOCK -> ALLOW across two packages
    db = SessionLocal()
    proj_id = generate_id("prj")
    scan_id = generate_id("scn")
    try:
        proj = Project(
            id=proj_id,
            organization_id="org_default",
            name="BatchSimProj",
            environment="production",
            criticality="high",
            created_at=utc_now(),
        )
        scan = Scan(
            id=scan_id,
            project_id=proj_id,
            status="COMPLETED",
            input_format="package_json",
            overall_score=88.0,
            risk_level="CRITICAL",
            policy_decision="BLOCK",
            created_at=utc_now(),
            completed_at=utc_now(),
        )
        c1 = Component(
            id=generate_id("cmp"),
            scan_id=scan_id,
            purl="pkg:npm/lodash@4.17.20",
            name="lodash",
            version="4.17.20",
            ecosystem="npm",
            scope="runtime",
            is_direct=True,
            is_pinned=True,
        )
        c2 = Component(
            id=generate_id("cmp"),
            scan_id=scan_id,
            purl="pkg:npm/reqact@1.0.0",
            name="reqact",
            version="1.0.0",
            ecosystem="npm",
            scope="runtime",
            is_direct=True,
            is_pinned=True,
        )
        f1 = Finding(
            id=generate_id("fnd"),
            scan_id=scan_id,
            component_purl="pkg:npm/lodash@4.17.20",
            component_name="lodash",
            category="VULNERABILITY",
            severity="CRITICAL",
            score=92.0,
            confidence=0.95,
            cve_id="CVE-2099-2222",
            title="Critical vuln in lodash",
            evidence={
                "source": "osv",
                "ecosystem": "npm",
                "affected_versions": [{"introduced": "0", "fixed": "4.18.0"}],
                "fixed_versions": ["4.18.0"],
            },
        )
        f2 = Finding(
            id=generate_id("fnd"),
            scan_id=scan_id,
            component_purl="pkg:npm/reqact@1.0.0",
            component_name="reqact",
            category="TYPOSQUATTING",
            severity="HIGH",
            score=80.0,
            confidence=0.9,
            title="Suspicious typosquat reqact",
            evidence={"source": "typosquatting"},
        )
        db.add_all([proj, scan, c1, c2, f1, f2])
        db.commit()

        # Single action (upgrade lodash only) keeps score_blockers showing reqact
        single = client.post(
            f"/api/v1/scans/{scan_id}/simulate",
            headers=admin_headers,
            json={"action": "upgrade", "component_purl": "pkg:npm/lodash@4.17.20", "target_version": "4.18.0"},
        )
        assert single.status_code == 200
        s_data = single.json()
        assert any(b["component_name"] == "reqact" for b in s_data["score_blockers"])

        # Batch action (upgrade lodash + remove reqact) drops BLOCK -> ALLOW
        batch = client.post(
            f"/api/v1/scans/{scan_id}/simulate",
            headers=admin_headers,
            json={
                "actions": [
                    {"action": "upgrade", "component_purl": "pkg:npm/lodash@4.17.20", "target_version": "4.18.0"},
                    {"action": "remove", "component_purl": "pkg:npm/reqact@1.0.0"},
                ]
            },
        )
        assert batch.status_code == 200, batch.text
        b_data = batch.json()
        assert b_data["is_batch"] is True
        assert b_data["original_policy_decision"] == "BLOCK"
        assert b_data["projected_policy_decision"] == "ALLOW"
        assert b_data["projected_score"] == 0.0
        assert b_data["score_blockers"] == []
    finally:
        db.query(Finding).filter(Finding.scan_id == scan_id).delete()
        db.query(Component).filter(Component.scan_id == scan_id).delete()
        db.query(Scan).filter(Scan.id == scan_id).delete()
        db.query(Project).filter(Project.id == proj_id).delete()
        db.query(NotificationSetting).filter(NotificationSetting.organization_id == "org_default").delete()
        db.commit()
        db.close()


def test_cron_runner_and_cross_tenant_notification_isolation(admin_headers: dict):
    """Standalone cron runner executes cleanly and notification settings remain strictly org-isolated."""
    from app.db.models import NotificationSetting, Organization, User
    from app.engine.cron_runner import run_cron_cycle

    db = SessionLocal()
    other_org_id = generate_id("org")
    other_setting_id = generate_id("ntf")
    try:
        db.add(Organization(id=other_org_id, name="Other Org", created_at=utc_now()))
        db.flush()
        db.add(
            NotificationSetting(
                id=other_setting_id,
                organization_id=other_org_id,
                enabled=True,
                email_recipients="secret-other@other.example",
                webhook_url=None,
                min_severity="CRITICAL",
                notify_fix_available=True,
                updated_at=utc_now(),
            )
        )
        db.commit()

        # Default-org caller must NOT see other org's notification settings
        client = TestClient(app)
        resp = client.get("/api/v1/alerts/settings", headers=admin_headers)
        assert resp.status_code == 200
        body = resp.json()
        assert body["organization_id"] == "org_default"
        assert "secret-other@other.example" not in (body["email_recipients"] or "")

        # Readiness probe exposes queue metrics & intel_scheduler_alive
        ready = client.get("/health/ready")
        assert ready.status_code == 200
        r_json = ready.json()
        assert "intel_scheduler_alive" in r_json
        assert set(r_json["queue"].keys()) == {"queued_jobs", "running_jobs", "failed_jobs"}

        # Standalone cron runner executes idempotently without fatal errors
        with patch("app.engine.cron_runner.sync_due_sources", return_value={"results": []}):
            cron_res = run_cron_cycle(worker_id="cron_test")
        assert cron_res["errors"] == []
        assert "stale_scan_recovery" in cron_res
        assert "notifications" in cron_res
    finally:
        db.query(NotificationSetting).filter(NotificationSetting.id == other_setting_id).delete()
        db.query(Organization).filter(Organization.id == other_org_id).delete()
        db.commit()
        db.close()


def test_match_now_is_org_scoped_and_honors_notify_fix_available(admin_headers: dict):
    """POST /api/v1/alerts/match-now only matches caller's org and respects notify_fix_available=False."""
    from app.db.models import Alert, Component, NotificationSetting, Organization, Project, Scan, VulnerabilityAdvisory
    from app.engine.monitoring.service import MonitoringService

    db = SessionLocal()
    other_org_id = generate_id("org")
    own_proj_id = generate_id("prj")
    other_proj_id = generate_id("prj")
    own_scan_id = generate_id("scn")
    other_scan_id = generate_id("scn")
    adv_id = generate_id("adv")
    try:
        db.add(Organization(id=other_org_id, name="Tenant B", created_at=utc_now()))
        db.flush()
        db.add(Project(id=own_proj_id, organization_id="org_default", name="Own App", environment="production", criticality="high", created_at=utc_now()))
        db.add(Project(id=other_proj_id, organization_id=other_org_id, name="Tenant B App", environment="production", criticality="high", created_at=utc_now()))
        db.flush()
        db.add(Scan(id=own_scan_id, project_id=own_proj_id, status="COMPLETED", completed_at=utc_now(), created_at=utc_now()))
        db.add(Scan(id=other_scan_id, project_id=other_proj_id, status="COMPLETED", completed_at=utc_now(), created_at=utc_now()))
        db.flush()
        db.add(Component(id=generate_id("cmp"), scan_id=own_scan_id, purl="pkg:npm/tiny-iso-test@1.0.0", ecosystem="npm", name="tiny-iso-test", version="1.0.0", scope="runtime", is_direct=True))
        db.add(Component(id=generate_id("cmp"), scan_id=other_scan_id, purl="pkg:npm/tiny-iso-test@1.0.0", ecosystem="npm", name="tiny-iso-test", version="1.0.0", scope="runtime", is_direct=True))
        db.add(
            VulnerabilityAdvisory(
                id=adv_id,
                source="osv",
                source_advisory_id="GHSA-iso-match-0001",
                cve_id="CVE-2026-99991",
                ecosystem="npm",
                package_name="tiny-iso-test",
                severity="HIGH",
                title="Isolation test advisory",
                affected_versions=["1.0.0"],
                affected_ranges=[],
                fixed_versions=[],
                advisory_status="ACTIVE",
            )
        )
        db.commit()

        client = TestClient(app)
        resp = client.post("/api/v1/alerts/match-now", headers=admin_headers)
        assert resp.status_code == 200, resp.text

        own_alerts = db.query(Alert).filter(Alert.project_id == own_proj_id).all()
        other_alerts = db.query(Alert).filter(Alert.project_id == other_proj_id).all()
        assert len(own_alerts) == 1
        assert len(other_alerts) == 0

        # Disable notify_fix_available for org_default, mark alert SENT, publish fixed version
        db.query(NotificationSetting).filter(NotificationSetting.organization_id == "org_default").delete()
        db.add(
            NotificationSetting(
                id=generate_id("ntf"),
                organization_id="org_default",
                enabled=True,
                email_recipients="dev@example.com",
                webhook_url=None,
                min_severity="HIGH",
                notify_fix_available=False,
                updated_at=utc_now(),
            )
        )
        own_alert = own_alerts[0]
        own_alert.notification_status = "SENT"
        own_alert.notification_attempts = 1
        adv = db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.id == adv_id).first()
        adv.fixed_versions = ["1.0.1"]
        db.commit()

        with patch("app.engine.monitoring.service.dispatch_alert_notification") as mock_dispatch:
            MonitoringService.match_advisories_against_projects(
                db,
                advisories=[adv],
                dispatch_notifications=True,
                organization_id="org_default",
            )
            mock_dispatch.assert_not_called()

        db.refresh(own_alert)
        assert "[Fix Available]" in own_alert.title
        assert own_alert.notification_status == "SENT"
        assert own_alert.notification_attempts == 1
    finally:
        db.query(Alert).filter(Alert.project_id.in_([own_proj_id, other_proj_id])).delete(synchronize_session=False)
        db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.id == adv_id).delete()
        db.query(Component).filter(Component.scan_id.in_([own_scan_id, other_scan_id])).delete(synchronize_session=False)
        db.query(Scan).filter(Scan.id.in_([own_scan_id, other_scan_id])).delete(synchronize_session=False)
        db.query(Project).filter(Project.id.in_([own_proj_id, other_proj_id])).delete(synchronize_session=False)
        db.query(NotificationSetting).filter(NotificationSetting.organization_id == "org_default").delete()
        db.query(Organization).filter(Organization.id == other_org_id).delete()
        db.commit()
        db.close()
