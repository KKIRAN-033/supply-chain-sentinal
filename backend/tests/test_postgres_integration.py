"""Live PostgreSQL Integration Tests for Phase 2 Hardening.

Requires a real PostgreSQL instance configured via SCS_TEST_POSTGRES_URL, e.g.:
  SCS_TEST_POSTGRES_URL="postgresql://sentinel:password@localhost:5432/sentinel_test"

Never substitutes SQLite. If SCS_TEST_POSTGRES_URL is not configured, tests skip.
If configured but PostgreSQL is unreachable or initialization fails, tests fail.
Never substitutes SQLite. in the local test environment.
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
from app.core.rate_limiter import SlidingWindowRateLimiter  # noqa: E402
from app.core.security import hash_password, hash_token, utc_now  # noqa: E402
from app.db import base as db_base  # noqa: E402
from app.db import repositories as repo  # noqa: E402
from app.db.models import (  # noqa: E402
    ApiKey,
    BootstrapRecord,
    Component,
    Dependency,
    Finding,
    IntelligenceSourceState,
    IntelligenceTargetedCheck,
    Project,
    RiskHistory,
    Scan,
    ScanJob,
    User,
    UserSession,
    VulnerabilityAdvisory,
)
from app.engine import orchestrator as orch_mod  # noqa: E402
from app.engine import worker as worker_mod  # noqa: E402
from app.engine.intelligence.base import VulnerabilityRecord  # noqa: E402


PG_TEST_URL = (os.environ.get("SCS_TEST_POSTGRES_URL") or "").strip()

pytestmark = pytest.mark.skipif(
    not PG_TEST_URL.lower().startswith("postgresql"),
    reason="Live PostgreSQL unavailable: set SCS_TEST_POSTGRES_URL=postgresql://... to execute PG integration tests.",
)


@pytest.fixture
def pg_db_env(monkeypatch):
    """Provision an isolated PostgreSQL schema per test and bind SessionLocal to it."""
    schema_name = f"scs_test_{uuid.uuid4().hex[:12]}"
    orig_engine = db_base.engine
    orig_db_url = settings.DATABASE_URL
    orig_session_bind = db_base.SessionLocal.kw.get("bind")

    admin_engine = None
    pg_engine = None
    schema_created = False

    try:
        try:
            admin_engine = create_engine(PG_TEST_URL, pool_pre_ping=True)
        except Exception as exc:
            pytest.fail(
                f"Failed to initialize PostgreSQL engine for SCS_TEST_POSTGRES_URL ({type(exc).__name__}).",
                pytrace=False,
            )

        try:
            with admin_engine.begin() as conn:
                conn.execute(text(f'CREATE SCHEMA "{schema_name}"'))
            schema_created = True
        except Exception as exc:
            pytest.fail(
                f"Failed to connect to PostgreSQL or create isolated test schema "
                f"using SCS_TEST_POSTGRES_URL ({type(exc).__name__}).",
                pytrace=False,
            )

        try:
            pg_engine = create_engine(
                PG_TEST_URL,
                pool_pre_ping=True,
                connect_args={"options": f"-csearch_path={schema_name}"},
            )

            settings.DATABASE_URL = PG_TEST_URL
            db_base.engine = pg_engine
            db_base.SessionLocal.configure(bind=pg_engine)
            db_base.init_db(pg_engine)

        except Exception as exc:
            pytest.fail(
                f"Failed to initialize isolated PostgreSQL test schema "
                f"({type(exc).__name__}).",
                pytrace=False,
            )

        yield pg_engine, schema_name
    finally:
        try:
            if pg_engine is not None:
                pg_engine.dispose()
        finally:
            try:
                db_base.engine = orig_engine
                settings.DATABASE_URL = orig_db_url
                db_base.SessionLocal.configure(bind=orig_session_bind)
            finally:
                try:
                    if schema_created and admin_engine is not None:
                        with admin_engine.begin() as conn:
                            conn.execute(text(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE'))
                finally:
                    if admin_engine is not None:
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


def test_pg_targeted_checks_migration_concurrent_upserts_ttl_and_cve_cna(pg_db_env, monkeypatch):
    """Verify PostgreSQL additive migration, uq_targeted_check_source_id, concurrent upserts, TTL expiry, and cve_cna registration."""
    import httpx
    from datetime import datetime, timezone
    from sqlalchemy import inspect
    from app.engine.intelligence.local import LocalProvider
    from app.engine.intelligence.sync_service import enrich_scan_with_intelligence
    from app.schemas.components import CanonicalComponent

    pg_engine, _ = pg_db_env

    # Simulate an existing PostgreSQL schema before targeted-checks, cve_cna, and server DEFAULT 0 upgrade
    with pg_engine.begin() as conn:
        conn.execute(text("DROP TABLE IF EXISTS intelligence_targeted_checks"))
        conn.execute(text("DELETE FROM intelligence_source_states WHERE source = 'cve_cna'"))
        conn.execute(text("ALTER TABLE intelligence_source_states ALTER COLUMN lease_generation DROP DEFAULT"))
        conn.execute(
            text(
                "INSERT INTO intelligence_source_states "
                "(source, enabled, status, sync_interval_seconds, source_cursor, lease_generation) "
                "VALUES ('ghsa', TRUE, 'FRESH', 900, '2026-12-01T00:00:00Z', 4) "
                "ON CONFLICT (source) DO UPDATE SET "
                "source_cursor = EXCLUDED.source_cursor, lease_generation = EXCLUDED.lease_generation"
            )
        )

    db_base.init_db(pg_engine)
    insp = inspect(pg_engine)
    assert "intelligence_targeted_checks" in set(insp.get_table_names())
    pg_uqs = [u["column_names"] for u in insp.get_unique_constraints("intelligence_targeted_checks")]
    pg_idx_names = {i["name"] for i in insp.get_indexes("intelligence_targeted_checks")}
    assert ["source", "identifier"] in pg_uqs or "uq_targeted_check_source_id" in pg_idx_names

    src_cols = {c["name"]: c for c in insp.get_columns("intelligence_source_states")}
    assert src_cols["lease_generation"]["nullable"] is False
    assert src_cols["lease_generation"].get("default") is not None

    # Verify additive migration added DEFAULT 0 while preserving NOT NULL constraint cleanly
    with pg_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO intelligence_source_states (source, enabled, status, sync_interval_seconds) "
                "VALUES ('tmp_default_chk', TRUE, 'STALE', 900)"
            )
        )
        assert conn.execute(
            text("SELECT lease_generation FROM intelligence_source_states WHERE source = 'tmp_default_chk'")
        ).scalar() == 0
        conn.execute(text("DELETE FROM intelligence_source_states WHERE source = 'tmp_default_chk'"))

    with pytest.raises(IntegrityError):
        with pg_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO intelligence_source_states (source, enabled, status, sync_interval_seconds, lease_generation) "
                    "VALUES ('tmp_null_chk', TRUE, 'STALE', 900, NULL)"
                )
            )

    db = db_base.SessionLocal()
    try:
        # Verify cve_cna registered cleanly while existing ghsa cursor & lease_generation remain preserved
        states = {s.source: s for s in db.query(IntelligenceSourceState).all()}
        assert "cve_cna" in states
        assert states["ghsa"].source_cursor == "2026-12-01T00:00:00Z"
        assert states["ghsa"].lease_generation == 4

        # Direct duplicate insert on (source, identifier) must fail with IntegrityError
        db.add(
            IntelligenceTargetedCheck(
                id="tch_pg_dup_1",
                source="ghsa",
                identifier="GHSA-PGUP-0001-0001",
                check_status="FOUND",
            )
        )
        db.commit()
        db.add(
            IntelligenceTargetedCheck(
                id="tch_pg_dup_2",
                source="ghsa",
                identifier="GHSA-PGUP-0001-0001",
                check_status="NOT_FOUND",
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
    finally:
        db.close()

    # Concurrent upserts via threads against PostgreSQL
    barrier = threading.Barrier(8)

    def _pg_worker(idx: int) -> None:
        wdb = db_base.SessionLocal()
        try:
            barrier.wait(timeout=5.0)
            repo.ensure_intelligence_source_states(wdb)
            repo.record_targeted_check_results(
                wdb,
                [
                    {
                        "source": "cve_cna",
                        "identifier": "CVE-2099-7001",
                        "check_status": "FOUND",
                        "source_updated_at": datetime(2026, 10, 15, 0, 0, 0),
                    }
                ],
            )
            repo.upsert_normalized_advisories(
                wdb,
                [
                    VulnerabilityRecord(
                        cve_id="CVE-2099-7001",
                        source_advisory_id="CVE-2099-7001",
                        ecosystem="npm",
                        package_name="acme-pg-conc",
                        severity="HIGH",
                        fixed_versions=[f"2.0.{idx}"],
                        source="cve_cna",
                        source_updated_at=datetime(2026, 10, 10 + idx, 0, 0, 0),
                    )
                ],
            )
        finally:
            wdb.close()

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_pg_worker, range(8)))

    chk_db = db_base.SessionLocal()
    try:
        assert chk_db.query(IntelligenceTargetedCheck).filter(
            IntelligenceTargetedCheck.source == "cve_cna",
            IntelligenceTargetedCheck.identifier == "CVE-2099-7001",
        ).count() == 1
        advs = chk_db.query(VulnerabilityAdvisory).filter(
            VulnerabilityAdvisory.source == "cve_cna",
            VulnerabilityAdvisory.cve_id == "CVE-2099-7001",
        ).all()
        assert len(advs) == 1
        assert advs[0].fixed_versions == ["2.0.7"]
    finally:
        chk_db.close()

    # Targeted check caching + TTL expiration test on PostgreSQL
    monkeypatch.setattr(LocalProvider, "get_vulnerabilities", lambda self, ecosystem, name, version: [])
    monkeypatch.setattr(settings, "ENABLE_OSV", True)
    monkeypatch.setattr(settings, "ENABLE_GHSA", True)
    monkeypatch.setattr(settings, "ENABLE_NVD", False)
    monkeypatch.setattr(settings, "ENABLE_CVE_CNA", False)
    monkeypatch.setattr(settings, "GITHUB_TOKEN", "pg-ghsa-tok")
    monkeypatch.setattr(settings, "TARGETED_REFRESH_TTL_SECONDS", 900)

    calls = []
    outage_mode = {"fail_ghsa": False}

    class _FakeHttpClient:
        def __init__(self, *a, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, json=None, params=None, headers=None, **kw):
            calls.append(url)
            if url.endswith("/querybatch"):
                return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-PG01-0001-0001", "modified": "2026-10-01T00:00:00Z"}]}]}, request=httpx.Request("POST", url))
            if "api.github.com/graphql" in url:
                if outage_mode["fail_ghsa"]:
                    raise httpx.ReadTimeout("PG simulated GHSA timeout")
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "securityAdvisory": {
                                "ghsaId": "GHSA-PG01-0001-0001",
                                "summary": "PG test",
                                "severity": "HIGH",
                                "publishedAt": "2026-09-01T00:00:00Z",
                                "updatedAt": "2026-10-01T00:00:00Z",
                                "withdrawnAt": None,
                                "identifiers": [{"type": "CVE", "value": "CVE-2099-7002"}],
                                "references": [],
                                "vulnerabilities": {"nodes": [{"package": {"ecosystem": "NPM", "name": "acme-pg-ttl"}, "vulnerableVersionRange": "< 3.0.0", "firstPatchedVersion": {"identifier": "3.0.0"}}]},
                            }
                        }
                    },
                    request=httpx.Request("POST", url),
                )
            return httpx.Response(404, json={}, request=httpx.Request("POST", url))

        def get(self, url, params=None, headers=None, **kw):
            calls.append(url)
            if "/vulns/" in url:
                return httpx.Response(
                    200,
                    json={
                        "id": "GHSA-PG01-0001-0001",
                        "modified": "2026-10-01T00:00:00Z",
                        "aliases": ["CVE-2099-7002"],
                        "database_specific": {"severity": "HIGH"},
                        "affected": [{"package": {"ecosystem": "npm", "name": "acme-pg-ttl"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "3.0.0"}]}]}],
                    },
                    request=httpx.Request("GET", url),
                )
            return httpx.Response(404, json={}, request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx, "Client", _FakeHttpClient)
    comp = CanonicalComponent(name="acme-pg-ttl", version="1.5.0", ecosystem="npm", purl="pkg:npm/acme-pg-ttl@1.5.0", scope="runtime", is_direct=True)

    scan_db = db_base.SessionLocal()
    try:
        f1, _ = enrich_scan_with_intelligence(scan_db, [comp])
        assert f1[0]["evidence"]["source_coverage"]["source_check_states"]["ghsa"] == "LIVE_FOUND"

        calls.clear()
        f2, _ = enrich_scan_with_intelligence(scan_db, [comp])
        assert not any("api.github.com" in u for u in calls)
        assert f2[0]["evidence"]["source_coverage"]["source_check_states"]["ghsa"] == "CACHED_FOUND"

        # Expire TTL on PostgreSQL and simulate GHSA timeout -> ERROR_STALE_CACHE (never confirmed!)
        exp_dt = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=2)
        scan_db.query(IntelligenceTargetedCheck).filter(IntelligenceTargetedCheck.source == "ghsa").update({IntelligenceTargetedCheck.last_checked_at: exp_dt})
        scan_db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.source == "ghsa").update({VulnerabilityAdvisory.last_validated_at: exp_dt, VulnerabilityAdvisory.last_fetched_at: exp_dt})
        scan_db.commit()

        outage_mode["fail_ghsa"] = True
        f3, _ = enrich_scan_with_intelligence(scan_db, [comp])
        cov3 = f3[0]["evidence"]["source_coverage"]
        assert cov3["coverage_complete"] is False
        assert cov3["source_check_states"]["ghsa"] == "ERROR_STALE_CACHE"
        assert "ghsa" in cov3["missing_sources"]
    finally:
        scan_db.close()


def test_pg_distributed_rate_limiter_atomic_across_engines(pg_db_env, monkeypatch):
    """Verify atomic PostgreSQL sliding-window rate limits across concurrent independent limiter engines."""
    from types import SimpleNamespace

    _, schema_name = pg_db_env
    e1 = create_engine(PG_TEST_URL, pool_pre_ping=True, connect_args={"options": f"-csearch_path={schema_name}"})
    e2 = create_engine(PG_TEST_URL, pool_pre_ping=True, connect_args={"options": f"-csearch_path={schema_name}"})
    try:
        monkeypatch.setattr(settings, "ENABLE_RATE_LIMITING", True)
        monkeypatch.setattr(settings, "RATE_LIMIT_PER_MINUTE", 8)
        monkeypatch.setattr(settings, "SCAN_RATE_LIMIT_PER_MINUTE", 3)

        l1 = SlidingWindowRateLimiter(engine=e1, now_fn=lambda: 1_800_000_010.0)
        l2 = SlidingWindowRateLimiter(engine=e2, now_fn=lambda: 1_800_000_010.0)
        barrier = threading.Barrier(16)

        def _req(path: str, method: str = "GET"):
            return SimpleNamespace(
                url=SimpleNamespace(path=path),
                method=method,
                client=SimpleNamespace(host="203.0.113.90"),
                headers=SimpleNamespace(get=lambda k, d=None: d),
            )

        def hit_api(idx: int) -> int:
            lim = l1 if idx % 2 == 0 else l2
            barrier.wait(timeout=5.0)
            resp = lim.check(_req("/api/v1/projects"))
            return 200 if resp is None else resp.status_code

        with ThreadPoolExecutor(max_workers=16) as pool:
            statuses = list(pool.map(hit_api, range(16)))
        assert statuses.count(200) == 8
        assert statuses.count(429) == 8

        # Scan-specific limit enforced across both engines cleanly
        l1.reset()
        scan_statuses = [
            200 if (l1 if i % 2 == 0 else l2).check(_req("/api/v1/projects/p1/scans", method="POST")) is None else 429
            for i in range(5)
        ]
        assert scan_statuses == [200, 200, 200, 429, 429]
        assert l1.cleanup_expired(now=1_800_000_500.0) >= 1

        # Distinct-client cap enforcement & non-eviction under concurrent PostgreSQL pg_advisory_xact_lock
        l1.reset()
        clock = {"now": 1_800_001_000.0}
        p1 = SlidingWindowRateLimiter(engine=e1, now_fn=lambda: clock["now"])
        p2 = SlidingWindowRateLimiter(engine=e2, now_fn=lambda: clock["now"])
        monkeypatch.setattr(settings, "RATE_LIMIT_PER_MINUTE", 10)
        monkeypatch.setattr(settings, "SCAN_RATE_LIMIT_PER_MINUTE", 5)
        monkeypatch.setattr(settings, "RATE_LIMIT_MAX_TRACKED_CLIENTS", 2)

        # Client A with both API and scan scopes counts as 1 distinct tracked client
        def _req_ip(ip: str, path: str = "/api/v1/projects", method: str = "GET"):
            return SimpleNamespace(
                url=SimpleNamespace(path=path),
                method=method,
                client=SimpleNamespace(host=ip),
                headers=SimpleNamespace(get=lambda k, d=None: d),
            )

        assert p1.check(_req_ip("198.51.100.1")) is None
        assert p2.check(_req_ip("198.51.100.1", "/api/v1/projects/p1/scans", "POST")) is None

        # Concurrent burst of 8 distinct new clients competing for the remaining 1 slot
        cap_barrier = threading.Barrier(8)

        def race_pg_ip(idx: int) -> int:
            lim = p1 if idx % 2 == 0 else p2
            cap_barrier.wait(timeout=5.0)
            res = lim.check(_req_ip(f"198.51.100.{idx + 10}"))
            return 200 if res is None else res.status_code

        with ThreadPoolExecutor(max_workers=8) as pool:
            race_codes = list(pool.map(race_pg_ip, range(8)))
        assert race_codes.count(200) == 1
        assert race_codes.count(503) == 7

        # Existing Client A still operates cleanly and is never evicted
        assert p1.check(_req_ip("198.51.100.1")) is None
        assert p1.cleanup_expired(now=clock["now"]) == 0
        with e1.connect() as pg_conn:
            assert pg_conn.execute(text("SELECT COUNT(DISTINCT client_ip) FROM rate_limit_buckets")).scalar() == 2

        # Expired buckets purge cleanly on next cycle and free slots
        clock["now"] = 1_800_001_500.0
        assert p2.check(_req_ip("198.51.100.99")) is None
    finally:
        e1.dispose()
        e2.dispose()
