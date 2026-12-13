"""Regression tests for Project Update (PATCH), Archive (DELETE), Restore, Listing, and Migration."""
import hashlib
import hmac
import json
import os
import sys
from unittest.mock import MagicMock

import pytest
from fastapi import BackgroundTasks
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import sessionmaker
from sqlalchemy.schema import CreateIndex, CreateTable

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from main import app  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.rate_limiter import limiter  # noqa: E402
from app.db import base as db_base  # noqa: E402
from app.db import repositories as repo  # noqa: E402
from app.db.models import AuditLog, Component, Dependency, Finding, Policy, Project, RiskHistory, Scan  # noqa: E402
from app.engine import orchestrator as orch_mod  # noqa: E402
from app.engine.monitoring.service import MonitoringService  # noqa: E402
from tests.conftest import create_user_and_headers  # noqa: E402


@pytest.fixture(autouse=True)
def reset_limiter():
    limiter.reset()
    yield
    limiter.reset()


@pytest.fixture
def client():
    return TestClient(app)


def test_project_patch_full_and_partial_updates_and_validation(client, admin_headers):
    """Verify PATCH updates allowed fields, preserves omitted fields, and rejects invalid/immutable payloads."""
    created = client.post(
        "/api/v1/projects",
        json={
            "name": "initial-service",
            "repo_url": "https://github.com/org/initial-service",
            "environment": "production",
            "criticality": "medium",
        },
        headers=admin_headers,
    )
    assert created.status_code == 201
    proj = created.json()
    proj_id = proj["id"]
    orig_org = proj["organization_id"]
    orig_owner = proj["owner_id"]

    # 1. Partial update changes only criticality and preserves name, repo_url, environment
    res_partial = client.patch(
        f"/api/v1/projects/{proj_id}",
        json={"criticality": "CRITICAL"},
        headers=admin_headers,
    )
    assert res_partial.status_code == 200
    partial_body = res_partial.json()
    assert partial_body["name"] == "initial-service"
    assert partial_body["repo_url"] == "https://github.com/org/initial-service"
    assert partial_body["environment"] == "production"
    assert partial_body["criticality"] == "critical"
    assert partial_body["id"] == proj_id
    assert partial_body["organization_id"] == orig_org
    assert partial_body["owner_id"] == orig_owner

    # 2. Full update across all 4 supported fields + verify trimming/normalization
    res_full = client.patch(
        f"/api/v1/projects/{proj_id}",
        json={
            "name": "  renamed-service  ",
            "repo_url": "https://github.com/org/renamed-service.git",
            "environment": "Staging",
            "criticality": "High",
        },
        headers=admin_headers,
    )
    assert res_full.status_code == 200
    full_body = res_full.json()
    assert full_body["name"] == "renamed-service"
    assert full_body["repo_url"] == "https://github.com/org/renamed-service.git"
    assert full_body["environment"] == "staging"
    assert full_body["criticality"] == "high"
    assert full_body["id"] == proj_id
    assert full_body["organization_id"] == orig_org
    assert full_body["owner_id"] == orig_owner

    # 3. Verify explicit null clears repo_url while leaving other fields unchanged
    res_clear_repo = client.patch(
        f"/api/v1/projects/{proj_id}",
        json={"repo_url": None},
        headers=admin_headers,
    )
    assert res_clear_repo.status_code == 200
    assert res_clear_repo.json()["repo_url"] is None
    assert res_clear_repo.json()["name"] == "renamed-service"

    # 4. Reject invalid values and immutable/extra fields instead of silently accepting them
    invalid_payloads = [
        {},
        {"name": ""},
        {"name": "   "},
        {"name": None},
        {"environment": "sandbox"},
        {"environment": ""},
        {"environment": None},
        {"criticality": "extreme"},
        {"criticality": None},
        {"repo_url": "not-a-valid-url"},
        {"repo_url": "javascript:alert(1)"},
        {"repo_url": "https://"},
        {"id": "prj_hijack"},
        {"organization_id": "org_other"},
        {"owner_id": "usr_other"},
        {"archived_at": "2026-01-01T00:00:00Z"},
    ]
    for bad in invalid_payloads:
        res_bad = client.patch(f"/api/v1/projects/{proj_id}", json=bad, headers=admin_headers)
        assert res_bad.status_code == 422, f"Expected 422 for payload {bad}, got {res_bad.status_code}: {res_bad.text}"

    # Verify audit event recorded for updates and persisted state unchanged by invalid requests
    db = db_base.SessionLocal()
    try:
        persisted = repo.get_project(db, proj_id)
        assert persisted.name == "renamed-service"
        assert persisted.environment == "staging"
        assert persisted.criticality == "high"
        assert persisted.organization_id == orig_org
        assert persisted.owner_id == orig_owner

        audits = db.query(AuditLog).filter(AuditLog.resource_id == proj_id, AuditLog.action == "project_updated").all()
        assert len(audits) == 3
    finally:
        db.close()


def test_project_lifecycle_auth_rbac_and_cross_org_isolation(client, admin_headers, analyst_headers, viewer_headers):
    """Enforce authentication, RBAC roles, and tenant isolation on update, archive, restore, and archived listing."""
    proj_a = client.post(
        "/api/v1/projects",
        json={"name": "tenant-a-proj", "environment": "production", "criticality": "high"},
        headers=admin_headers,
    ).json()
    proj_a_id = proj_a["id"]

    org_b_headers = create_user_and_headers(
        "proj-lifecycle-orgb@other.local",
        role="admin",
        org_id="org_proj_lifecycle_b",
        org_name="Org Lifecycle B",
    )
    proj_b = client.post(
        "/api/v1/projects",
        json={"name": "tenant-b-proj", "environment": "staging"},
        headers=org_b_headers,
    ).json()
    proj_b_id = proj_b["id"]

    # 1. Unauthenticated access rejected with 401
    assert client.get("/api/v1/projects/archived").status_code == 401
    assert client.patch(f"/api/v1/projects/{proj_a_id}", json={"name": "x"}).status_code == 401
    assert client.delete(f"/api/v1/projects/{proj_a_id}").status_code == 401
    assert client.post(f"/api/v1/projects/{proj_a_id}/restore").status_code == 401

    # 2. Viewer can read archived list within org, but cannot update/archive/restore (403)
    assert client.get("/api/v1/projects/archived", headers=viewer_headers).status_code == 200
    assert client.patch(f"/api/v1/projects/{proj_a_id}", json={"name": "viewer-edit"}, headers=viewer_headers).status_code == 403
    assert client.delete(f"/api/v1/projects/{proj_a_id}", headers=viewer_headers).status_code == 403
    assert client.post(f"/api/v1/projects/{proj_a_id}/restore", headers=viewer_headers).status_code == 403

    # 3. Cross-organization admin blocked (403) from org A mutations & archived listing isolation
    assert client.patch(f"/api/v1/projects/{proj_a_id}", json={"name": "cross-org"}, headers=org_b_headers).status_code == 403
    assert client.delete(f"/api/v1/projects/{proj_a_id}", headers=org_b_headers).status_code == 403
    assert client.post(f"/api/v1/projects/{proj_a_id}/restore", headers=org_b_headers).status_code == 403

    # Analyst in org A can update & archive, and org B never sees org A in /projects/archived
    assert client.patch(f"/api/v1/projects/{proj_a_id}", json={"name": "tenant-a-updated"}, headers=analyst_headers).status_code == 200
    assert client.delete(f"/api/v1/projects/{proj_a_id}", headers=analyst_headers).status_code == 200
    assert client.delete(f"/api/v1/projects/{proj_b_id}", headers=org_b_headers).status_code == 200

    org_b_archived_ids = [p["id"] for p in client.get("/api/v1/projects/archived", headers=org_b_headers).json()]
    assert proj_b_id in org_b_archived_ids
    assert proj_a_id not in org_b_archived_ids

    org_a_archived_ids = [p["id"] for p in client.get("/api/v1/projects/archived", headers=admin_headers).json()]
    assert proj_a_id in org_a_archived_ids
    assert proj_b_id not in org_a_archived_ids


def test_project_archive_restore_listing_mutations_and_data_preservation(
    client, admin_headers, analyst_headers, monkeypatch
):
    """Verify soft archive, restore, active/archived listing, mutation blocking, and full scan/policy preservation."""
    monkeypatch.setattr(settings, "ENABLE_OSV", False)
    monkeypatch.setattr(settings, "ENABLE_NVD", False)
    monkeypatch.setattr(settings, "ENABLE_GHSA", False)

    proj_res = client.post(
        "/api/v1/projects",
        json={"name": "archive-target", "repo_url": "https://github.com/org/archive-target", "environment": "production", "criticality": "high"},
        headers=admin_headers,
    )
    assert proj_res.status_code == 201
    proj_id = proj_res.json()["id"]

    # Create a completed scan with real components, dependencies, findings, risk history, and policy
    manifest = json.dumps({
        "name": "archive-target",
        "version": "1.0.0",
        "dependencies": {"express": "4.18.2", "lodash": "4.17.20"},
    })
    db = db_base.SessionLocal()
    try:
        scan = repo.create_scan(db, proj_id, input_format="package_json")
        scan_id = str(scan.id)
        orch_mod.run_scan(scan_id, manifest, db)
        comp_cnt = db.query(Component).filter(Component.scan_id == scan_id).count()
        dep_cnt = db.query(Dependency).filter(Dependency.scan_id == scan_id).count()
        fnd_cnt = db.query(Finding).filter(Finding.scan_id == scan_id).count()
        rh_cnt = db.query(RiskHistory).filter(RiskHistory.scan_id == scan_id).count()
        assert comp_cnt >= 3
        assert rh_cnt == 1
    finally:
        db.close()

    pol_res = client.post(
        f"/api/v1/projects/{proj_id}/policies",
        json={"name": "Production Gate", "environment": "production", "rules": {"CRITICAL": "BLOCK"}},
        headers=analyst_headers,
    )
    assert pol_res.status_code == 201
    policy_id = pol_res.json()["id"]

    # Before archive: appears in active list, absent from archived list, restore rejected (409)
    assert proj_id in [p["id"] for p in client.get("/api/v1/projects", headers=admin_headers).json()]
    assert proj_id not in [p["id"] for p in client.get("/api/v1/projects/archived", headers=admin_headers).json()]
    res_restore_active = client.post(f"/api/v1/projects/{proj_id}/restore", headers=admin_headers)
    assert res_restore_active.status_code == 409

    # 1. Archive via DELETE (soft delete)
    arch_res = client.delete(f"/api/v1/projects/{proj_id}", headers=admin_headers)
    assert arch_res.status_code == 200
    arch_body = arch_res.json()
    assert arch_body["status"] == "archived"
    assert arch_body["project"]["id"] == proj_id
    assert arch_body["project"]["archived_at"] is not None
    first_archived_at = arch_body["project"]["archived_at"]

    # Repeated archive returns 409 and does not overwrite original archived_at
    rep_arch = client.delete(f"/api/v1/projects/{proj_id}", headers=analyst_headers)
    assert rep_arch.status_code == 409
    assert client.get(f"/api/v1/projects/{proj_id}", headers=admin_headers).json()["archived_at"] == first_archived_at

    # Active listing excludes archived project; /projects/archived returns it (before /{project_id} route)
    assert proj_id not in [p["id"] for p in client.get("/api/v1/projects", headers=admin_headers).json()]
    archived_items = client.get("/api/v1/projects/archived", headers=admin_headers).json()
    matched_arch = [p for p in archived_items if p["id"] == proj_id]
    assert len(matched_arch) == 1
    assert matched_arch[0]["archived_at"] is not None
    assert matched_arch[0]["total_scans"] == 1

    # 2. Mutating operations rejected while archived (update, new scan, policy mutations)
    assert client.patch(f"/api/v1/projects/{proj_id}", json={"name": "should-fail"}, headers=admin_headers).status_code == 409
    assert client.post(
        f"/api/v1/projects/{proj_id}/scans",
        json={"raw_content": manifest},
        headers=analyst_headers,
    ).status_code == 409
    assert client.post(
        f"/api/v1/projects/{proj_id}/policies",
        json={"name": "Nope", "environment": "production", "rules": {"HIGH": "BLOCK"}},
        headers=analyst_headers,
    ).status_code == 409
    assert client.post(
        f"/api/v1/projects/{proj_id}/policies/ai-generate",
        json={"environment": "production"},
        headers=analyst_headers,
    ).status_code == 409
    assert client.delete(f"/api/v1/projects/{proj_id}/policies/{policy_id}", headers=analyst_headers).status_code == 409

    # Webhook & continuous monitoring triggers also refuse archived projects
    wh_body = json.dumps({"after": "deadbeef1234", "repository": {"html_url": "https://github.com/org/archive-target"}}).encode("utf-8")
    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsec_lifecycle_archive_test")
    wh_sig = "sha256=" + hmac.new(b"whsec_lifecycle_archive_test", wh_body, hashlib.sha256).hexdigest()
    res_wh = client.post(
        "/api/v1/webhooks/github",
        content=wh_body,
        headers={
            "X-Hub-Signature-256": wh_sig,
            "X-Sentinel-Project-Id": proj_id,
            "Content-Type": "application/json",
        },
    )
    assert res_wh.status_code == 409

    db_mon = db_base.SessionLocal()
    try:
        bg = BackgroundTasks()
        with pytest.raises(ValueError, match="archived"):
            MonitoringService.trigger_scheduled_scan(proj_id, bg, db_mon)
        with pytest.raises(ValueError, match="archived"):
            MonitoringService.trigger_repo_change(proj_id, "deadbeef1234", manifest, bg, db_mon, input_format="package_json")
    finally:
        db_mon.close()

    # 3. Historical scan reports, findings, dependencies, risk history, and policies remain readable
    assert client.get(f"/api/v1/projects/{proj_id}", headers=admin_headers).status_code == 200
    assert client.get(f"/api/v1/scans/{scan_id}/report", headers=admin_headers).status_code == 200
    assert client.get(f"/api/v1/scans/{scan_id}/findings", headers=admin_headers).status_code == 200
    assert client.get(f"/api/v1/projects/{proj_id}/dependencies", headers=admin_headers).status_code == 200
    assert len(client.get(f"/api/v1/projects/{proj_id}/risk-history", headers=admin_headers).json()) == 1
    assert len(client.get(f"/api/v1/projects/{proj_id}/policies", headers=admin_headers).json()) == 1

    # 4. Restore project via POST /restore
    rest_res = client.post(f"/api/v1/projects/{proj_id}/restore", headers=analyst_headers)
    assert rest_res.status_code == 200
    rest_body = rest_res.json()
    assert rest_body["status"] == "restored"
    assert rest_body["project"]["id"] == proj_id
    assert rest_body["project"]["archived_at"] is None

    # Repeated restore rejected cleanly (409)
    assert client.post(f"/api/v1/projects/{proj_id}/restore", headers=admin_headers).status_code == 409

    # Project returns to active list and disappears from archived list
    assert proj_id in [p["id"] for p in client.get("/api/v1/projects", headers=admin_headers).json()]
    assert proj_id not in [p["id"] for p in client.get("/api/v1/projects/archived", headers=admin_headers).json()]

    # Verify physical DB row & all child scan/policy/risk records survived archive + restore + audit events
    db_verify = db_base.SessionLocal()
    try:
        proj_row = repo.get_project(db_verify, proj_id)
        assert proj_row is not None
        assert proj_row.archived_at is None
        assert db_verify.query(Scan).filter(Scan.project_id == proj_id).count() == 1
        assert db_verify.query(Component).filter(Component.scan_id == scan_id).count() == comp_cnt
        assert db_verify.query(Dependency).filter(Dependency.scan_id == scan_id).count() == dep_cnt
        assert db_verify.query(Finding).filter(Finding.scan_id == scan_id).count() == fnd_cnt
        assert db_verify.query(RiskHistory).filter(RiskHistory.scan_id == scan_id).count() == 1
        assert db_verify.query(Policy).filter(Policy.id == policy_id).count() == 1

        arch_audit = (
            db_verify.query(AuditLog)
            .filter(AuditLog.resource_id == proj_id, AuditLog.action == "project_archived")
            .first()
        )
        assert arch_audit is not None
        assert arch_audit.user_id is not None
        assert arch_audit.details["project_id"] == proj_id
        assert arch_audit.details["archived_by"] == arch_audit.user_id
        assert arch_audit.details["archived_at"]

        rest_audit = (
            db_verify.query(AuditLog)
            .filter(AuditLog.resource_id == proj_id, AuditLog.action == "project_restored")
            .first()
        )
        assert rest_audit is not None
        assert rest_audit.user_id is not None
        assert rest_audit.details["project_id"] == proj_id
    finally:
        db_verify.close()

    # Project accepts updates and new scans again after restore
    assert client.patch(f"/api/v1/projects/{proj_id}", json={"criticality": "critical"}, headers=admin_headers).status_code == 200
    assert client.post(
        f"/api/v1/projects/{proj_id}/scans",
        json={"raw_content": manifest},
        headers=analyst_headers,
    ).status_code == 202


def test_project_archived_at_migration_sqlite_and_postgres_ddl(tmp_path):
    """Verify additive archived_at column + index migration preserves SQLite rows and compiles valid PostgreSQL DDL."""
    db_file = tmp_path / "legacy_pre_archive.db"
    eng = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})

    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE organizations (id VARCHAR PRIMARY KEY, name VARCHAR NOT NULL, created_at DATETIME)"))
        conn.execute(
            text(
                "CREATE TABLE users (id VARCHAR PRIMARY KEY, organization_id VARCHAR NOT NULL REFERENCES organizations(id), "
                "username VARCHAR NOT NULL UNIQUE, name VARCHAR NOT NULL, role VARCHAR NOT NULL, "
                "password_hash TEXT NOT NULL, is_active BOOLEAN NOT NULL DEFAULT 1, "
                "created_at DATETIME, updated_at DATETIME, last_login_at DATETIME)"
            )
        )
        conn.execute(
            text(
                "CREATE TABLE projects (id VARCHAR PRIMARY KEY, organization_id VARCHAR NOT NULL REFERENCES organizations(id) ON DELETE CASCADE, "
                "owner_id VARCHAR REFERENCES users(id) ON DELETE SET NULL, name VARCHAR NOT NULL, repo_url VARCHAR, "
                "environment VARCHAR, criticality VARCHAR, created_at DATETIME)"
            )
        )
        conn.execute(text("INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization')"))
        conn.execute(
            text(
                "INSERT INTO projects (id, organization_id, name, environment, criticality) "
                "VALUES ('prj_legacy_1', 'org_default', 'Legacy Active App', 'production', 'high')"
            )
        )

    pre_cols = {c["name"] for c in inspect(eng).get_columns("projects")}
    assert "archived_at" not in pre_cols

    # Run standard init_db migration
    db_base.init_db(eng)
    # Idempotent second run must also succeed without error
    db_base.init_db(eng)

    post_cols = {c["name"] for c in inspect(eng).get_columns("projects")}
    assert "archived_at" in post_cols

    with eng.connect() as conn:
        idx_names = {r[1] for r in conn.execute(text("PRAGMA index_list('projects')")).fetchall()}
        assert "ix_projects_archived_at" in idx_names
        assert conn.execute(text("PRAGMA foreign_key_check")).fetchall() == []
        row = conn.execute(text("SELECT name, archived_at FROM projects WHERE id = 'prj_legacy_1'")).fetchone()
        assert row[0] == "Legacy Active App"
        assert row[1] is None

    Sess = sessionmaker(autocommit=False, autoflush=False, bind=eng)
    db = Sess()
    try:
        active = repo.list_projects(db, org_id="org_default", archived=False)
        assert [p.id for p in active] == ["prj_legacy_1"]
        assert repo.list_projects(db, org_id="org_default", archived=True) == []
    finally:
        db.close()
        eng.dispose()

    # Verify PostgreSQL dialect DDL and init_db PostgreSQL migration SQL path
    pg_dialect = postgresql.dialect()
    pg_table_sql = str(CreateTable(Project.__table__).compile(dialect=pg_dialect))
    assert "archived_at TIMESTAMP WITHOUT TIME ZONE" in pg_table_sql
    pg_idx = next(idx for idx in Project.__table__.indexes if idx.name == "ix_projects_archived_at")
    pg_idx_sql = str(CreateIndex(pg_idx).compile(dialect=pg_dialect))
    assert "ix_projects_archived_at" in pg_idx_sql
    assert "archived_at" in pg_idx_sql

    # Verify _ensure_column + _ensure_index generate valid PG SQL when PostgreSQL inspector lacks column/index
    executed_pg_sql: list[str] = []
    mock_conn = MagicMock()
    mock_conn.execute.side_effect = lambda stmt: executed_pg_sql.append(str(stmt))
    mock_cm = MagicMock()
    mock_cm.__enter__.return_value = mock_conn
    mock_cm.__exit__.return_value = False
    mock_pg_engine = MagicMock()
    mock_pg_engine.dialect.name = "postgresql"
    mock_pg_engine.begin.return_value = mock_cm

    with pytest.MonkeyPatch.context() as mp:
        fake_inspector = MagicMock()
        fake_inspector.get_table_names.return_value = ["projects"]
        fake_inspector.get_columns.side_effect = [
            [{"name": "id"}, {"name": "name"}],  # before _ensure_column
            [{"name": "id"}, {"name": "name"}, {"name": "archived_at"}],  # before _ensure_index
        ]
        fake_inspector.get_indexes.return_value = []
        mp.setattr(db_base, "inspect", lambda _e: fake_inspector)

        db_base._ensure_column(mock_pg_engine, "projects", "archived_at", "TIMESTAMP WITHOUT TIME ZONE")
        db_base._ensure_index(mock_pg_engine, "projects", "archived_at", "ix_projects_archived_at")

    assert executed_pg_sql == [
        'ALTER TABLE "projects" ADD COLUMN "archived_at" TIMESTAMP WITHOUT TIME ZONE',
        'CREATE INDEX IF NOT EXISTS "ix_projects_archived_at" ON "projects" ("archived_at")',
    ]
