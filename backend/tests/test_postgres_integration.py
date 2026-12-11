"""Live PostgreSQL Integration Tests for Phase 2 Hardening.

Requires a real PostgreSQL instance configured via SCS_TEST_POSTGRES_URL, e.g.:
  SCS_TEST_POSTGRES_URL="postgresql://sentinel:password@localhost:5432/sentinel_test"

Never substitutes SQLite. Skips cleanly with explicit reporting when live
PostgreSQL credentials/instance are unavailable in the local test environment.
"""
import json
import os
import secrets
import sys
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from main import app  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.security import hash_password, hash_token, utc_now  # noqa: E402
from app.db import base as db_base  # noqa: E402
from app.db import repositories as repo  # noqa: E402
from app.db.models import (  # noqa: E402
    ApiKey,
    BootstrapRecord,
    Component,
    Dependency,
    Finding,
    Project,
    RiskHistory,
    Scan,
    ScanJob,
    User,
    UserSession,
)
from app.engine import orchestrator as orch_mod  # noqa: E402
from app.engine import worker as worker_mod  # noqa: E402


PG_TEST_URL = (os.environ.get("SCS_TEST_POSTGRES_URL") or "").strip()

pytestmark = pytest.mark.skipif(
    not PG_TEST_URL.lower().startswith("postgresql"),
    reason="Live PostgreSQL unavailable: set SCS_TEST_POSTGRES_URL=postgresql://... to execute PG integration tests.",
)


@pytest.fixture
def pg_db_env(monkeypatch):
    """Provision an isolated PostgreSQL schema per test and bind SessionLocal to it."""
    schema_name = f"scs_test_{uuid.uuid4().hex[:12]}"
    admin_engine = create_engine(PG_TEST_URL, pool_pre_ping=True)
    try:
        with admin_engine.begin() as conn:
            conn.execute(text(f'CREATE SCHEMA "{schema_name}"'))
    except Exception as exc:
        admin_engine.dispose()
        pytest.skip(f"Unable to connect to PostgreSQL at SCS_TEST_POSTGRES_URL: {exc}")

    pg_engine = create_engine(
        PG_TEST_URL,
        pool_pre_ping=True,
        connect_args={"options": f"-csearch_path={schema_name}"},
    )
    orig_engine = db_base.engine
    orig_db_url = settings.DATABASE_URL
    settings.DATABASE_URL = PG_TEST_URL
    db_base.engine = pg_engine
    db_base.SessionLocal.configure(bind=pg_engine)
    db_base.init_db(pg_engine)

    try:
        yield pg_engine, schema_name
    finally:
        pg_engine.dispose()
        db_base.engine = orig_engine
        settings.DATABASE_URL = orig_db_url
        db_base.SessionLocal.configure(bind=orig_engine)
        with admin_engine.begin() as conn:
            conn.execute(text(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE'))
        admin_engine.dispose()


def test_pg_concurrent_initial_admin_bootstrap(pg_db_env):
    """Concurrent HTTP bootstrap requests against real PostgreSQL create strictly 1 admin."""
    orig_allow = settings.ALLOW_PUBLIC_BOOTSTRAP
    orig_tok = settings.BOOTSTRAP_TOKEN
    settings.ALLOW_PUBLIC_BOOTSTRAP = False
    prov_token = "pg-concurrent-bootstrap-token-32ch"
    settings.BOOTSTRAP_TOKEN = prov_token
    barrier = threading.Barrier(8)

    def attempt(idx: int) -> int:
        local_client = TestClient(app)
        barrier.wait(timeout=5.0)
        res = local_client.post(
            "/api/v1/auth/bootstrap",
            headers={"X-Bootstrap-Token": prov_token},
            json={
                "username": f"pg-racer-{idx}@org.test",
                "name": f"PG Racer {idx}",
                "password": "PgBootstrapStrong#2026",
            },
        )
        return res.status_code

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            codes = list(pool.map(attempt, range(8)))
        assert codes.count(201) == 1
        assert all(c in (201, 409) for c in codes)

        db = db_base.SessionLocal()
        try:
            assert db.query(User).count() == 1
            assert db.query(BootstrapRecord).count() == 1
        finally:
            db.close()
    finally:
        settings.ALLOW_PUBLIC_BOOTSTRAP = orig_allow
        settings.BOOTSTRAP_TOKEN = orig_tok


def test_pg_api_key_org_isolation_and_session_revocation(pg_db_env):
    """Verify org-scoped API keys and DB session revocation on real PostgreSQL."""
    client = TestClient(app)
    db = db_base.SessionLocal()
    try:
        org_a = repo.ensure_default_organization(db)
        org_b = repo.create_organization(db, "PG Org B", org_id="org_pg_b")
        u_a = repo.create_user(db, org_a.id, "pg-a@org.test", "PG Admin A", "admin", hash_password("PgStrongPass#2026"))
        u_b = repo.create_user(db, org_b.id, "pg-b@org.test", "PG Admin B", "admin", hash_password("PgStrongPass#2026"))

        proj_a = repo.create_project(db, org_a.id, "pg-proj-a", owner_id=u_a.id)

        raw_key_b = f"sck_{secrets.token_urlsafe(32)}"
        repo.create_api_key(db, org_b.id, u_b.id, "Org B Key", raw_key_b[:12], hash_token(raw_key_b), role="admin")

        tok_a = f"sct_{secrets.token_urlsafe(32)}"
        repo.create_user_session(db, u_a.id, hash_token(tok_a), expires_at=utc_now() + timedelta(hours=1))
        proj_a_id = str(proj_a.id)
    finally:
        db.close()

    # Cross-org API key denied
    assert client.get(f"/api/v1/projects/{proj_a_id}", headers={"X-API-Key": raw_key_b}).status_code == 403

    # Session works then immediately rejects after logout revocation
    assert client.get(f"/api/v1/projects/{proj_a_id}", headers={"Authorization": f"Bearer {tok_a}"}).status_code == 200
    assert client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {tok_a}"}).status_code == 200
    assert client.get(f"/api/v1/projects/{proj_a_id}", headers={"Authorization": f"Bearer {tok_a}"}).status_code == 401


def test_pg_lease_fencing_heartbeat_crash_recovery_and_idempotency(pg_db_env):
    """Verify PostgreSQL row-level lease renewal, stale write rejection, recovery, and idempotency."""
    manifest = json.dumps({"name": "pg-app", "dependencies": {"express": "4.18.2", "lodash": "4.17.20"}})
    db = db_base.SessionLocal()
    try:
        org = repo.ensure_default_organization(db)
        proj = repo.create_project(db, org.id, "pg-worker-proj", environment="production")
        scan = repo.create_scan(db, proj.id, input_format="package_json")
        job = repo.create_scan_job(db, scan.id, proj.id, manifest, max_attempts=3)
        scan_id = str(scan.id)
        job_id = str(job.id)
        proj_id = str(proj.id)
    finally:
        db.close()

    # Claim as Worker A (gen=1), renew lease, simulate crash -> recover -> complete as Worker B (gen=2)
    db_a = db_base.SessionLocal()
    try:
        claimed_a = repo.claim_scan_job(db_a, job_id, "pg-worker-A")
        assert claimed_a is not None
        lease_a = repo.ScanLease(job_id=job_id, scan_id=scan_id, worker_id="pg-worker-A", lease_generation=int(claimed_a.lease_generation))
        assert repo.renew_scan_job_lease(db_a, job_id, "pg-worker-A", lease_generation=lease_a.lease_generation) is True
        # Partial Stage 2 write + partial RiskHistory before simulated expiry/crash
        repo.save_components(
            db_a, scan_id, [{"purl": "pkg:npm/pg-app@1.0.0", "name": "pg-app", "version": "1.0.0", "ecosystem": "npm"}], lease=lease_a
        )
        repo.save_risk_history(db_a, proj_id, scan_id, score=50.0, risk_level="MEDIUM", lease=lease_a)
        db_a.query(ScanJob).filter(ScanJob.id == job_id).update(
            {ScanJob.locked_at: utc_now().replace(tzinfo=None) - timedelta(seconds=600)}, synchronize_session=False
        )
        db_a.commit()
        # Expired lease must NOT renew or write on PostgreSQL even BEFORE recovery runs
        assert repo.renew_scan_job_lease(db_a, job_id, "pg-worker-A", lease_generation=lease_a.lease_generation) is False
        with pytest.raises(repo.StaleLeaseError):
            repo.save_findings(
                db_a, scan_id, [{"component_purl": "pkg:npm/pg-app@1.0.0", "category": "VULNERABILITY", "severity": "HIGH", "score": 80.0}], lease=lease_a
            )
    finally:
        db_a.close()

    rec_db = db_base.SessionLocal()
    try:
        assert repo.recover_stale_scan_jobs(rec_db, lease_seconds=300) == {"requeued": 1, "failed": 0}
        assert rec_db.query(RiskHistory).filter(RiskHistory.scan_id == scan_id).count() == 0
    finally:
        rec_db.close()

    assert worker_mod.execute_scan_job(scan_id, worker_id="pg-worker-B", heartbeat_interval=1.0) is True

    # Stale Worker A rejected at PostgreSQL transaction boundary
    stale_db = db_base.SessionLocal()
    try:
        with pytest.raises(repo.StaleLeaseError):
            repo.save_findings(
                stale_db, scan_id, [{"component_purl": "pkg:npm/x@1", "category": "VULNERABILITY", "severity": "LOW", "score": 1.0}], lease=lease_a
            )
        assert repo.complete_scan_job(stale_db, scan_id, worker_id="pg-worker-A", lease_generation=1) is False
    finally:
        stale_db.close()

    # Verify idempotent single copy of results + DB unique constraint enforcement
    verify_db = db_base.SessionLocal()
    try:
        assert repo.get_scan(verify_db, scan_id).status == "COMPLETED"
        assert verify_db.query(Component).filter(Component.scan_id == scan_id).count() == 3
        assert verify_db.query(RiskHistory).filter(RiskHistory.scan_id == scan_id).count() == 1
        verify_db.add(Component(id="cmp_pg_dup", scan_id=scan_id, purl="pkg:npm/express@4.18.2", name="express", version="4.18.2"))
        with pytest.raises(IntegrityError):
            verify_db.commit()
        verify_db.rollback()
    finally:
        verify_db.close()
