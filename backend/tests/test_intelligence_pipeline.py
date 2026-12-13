"""Comprehensive Mocked Integration Tests for Live Vulnerability Intelligence, Sync Locks & Scan Engine Fixes."""
import json
import os
import sys
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import httpx
import pytest
from sqlalchemy import create_engine, inspect, text
from starlette.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from main import app  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.db import base as db_base  # noqa: E402
from app.db import repositories as repo  # noqa: E402
from app.db.models import IntelligenceSourceState, IntelligenceSyncHistory, IntelligenceTargetedCheck, VulnerabilityAdvisory  # noqa: E402
from app.engine.intelligence.base import VulnerabilityRecord  # noqa: E402
from app.engine.intelligence.cve_cna import CVECNAProvider, normalize_cve_v5_record  # noqa: E402
from app.engine.intelligence.ghsa import GHSAProvider  # noqa: E402
from app.engine.intelligence.http_client import validate_intelligence_url  # noqa: E402
from app.engine.intelligence.kev import CISAKEVProvider  # noqa: E402
from app.engine.intelligence.nvd import NVDProvider  # noqa: E402
from app.engine.intelligence.osv import OSVProvider  # noqa: E402
from app.engine.intelligence.sync_service import (  # noqa: E402
    compute_effective_freshness,
    get_intelligence_freshness_report,
    sync_source,
)
from app.engine.intelligence.versioning import is_target_version_safe, pick_primary_fixed_version  # noqa: E402
from app.engine.orchestrator import run_scan  # noqa: E402
from app.engine.worker import scan_worker  # noqa: E402
from tests.conftest import create_user_and_headers  # noqa: E402


def _mock_http_router(calls: List[Dict[str, Any]], handler):
    """Build a fake httpx.Client delegating GET/POST calls to handler(method, url, json, params, headers)."""

    class FakeClient:
        def __init__(self, *args, **kwargs):
            self.timeout = kwargs.get("timeout")

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def post(self, url, json=None, params=None, headers=None, **kwargs):
            calls.append({"method": "POST", "url": url, "json": json, "params": params, "headers": headers})
            return handler("POST", url, json, params, headers)

        def get(self, url, params=None, headers=None, **kwargs):
            calls.append({"method": "GET", "url": url, "json": None, "params": params, "headers": headers})
            return handler("GET", url, None, params, headers)

    return FakeClient


def _resp(url: str, status_code: int, payload: Any, headers: Dict[str, str] | None = None) -> httpx.Response:
    req = httpx.Request("GET", url)
    if isinstance(payload, (dict, list)):
        return httpx.Response(status_code, json=payload, headers=headers or {}, request=req)
    return httpx.Response(status_code, content=str(payload).encode("utf-8"), headers=headers or {}, request=req)


def _cleanup_project(project_id: str):
    from app.db.models import AuditLog, Component, Dependency, Finding, Policy, Project, RiskHistory, Scan, ScanJob

    db = db_base.SessionLocal()
    try:
        scan_ids = [s.id for s in db.query(Scan).filter(Scan.project_id == project_id).all()]
        if scan_ids:
            db.query(Finding).filter(Finding.scan_id.in_(scan_ids)).delete(synchronize_session=False)
            db.query(Component).filter(Component.scan_id.in_(scan_ids)).delete(synchronize_session=False)
            db.query(Dependency).filter(Dependency.scan_id.in_(scan_ids)).delete(synchronize_session=False)
            db.query(ScanJob).filter(ScanJob.scan_id.in_(scan_ids)).delete(synchronize_session=False)
            db.query(RiskHistory).filter(RiskHistory.scan_id.in_(scan_ids)).delete(synchronize_session=False)
            db.query(Scan).filter(Scan.id.in_(scan_ids)).delete(synchronize_session=False)
        db.query(RiskHistory).filter(RiskHistory.project_id == project_id).delete(synchronize_session=False)
        db.query(Policy).filter(Policy.project_id == project_id).delete(synchronize_session=False)
        db.query(AuditLog).filter(AuditLog.resource_id == project_id).delete(synchronize_session=False)
        db.query(Project).filter(Project.id == project_id).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


def _reset_intelligence_tables():
    db = db_base.SessionLocal()
    try:
        db.query(IntelligenceTargetedCheck).delete(synchronize_session=False)
        db.query(IntelligenceSyncHistory).delete(synchronize_session=False)
        db.query(IntelligenceSourceState).delete(synchronize_session=False)
        db.query(VulnerabilityAdvisory).delete(synchronize_session=False)
        db.commit()
        repo.ensure_intelligence_source_states(db)
    finally:
        db.close()


def test_intelligence_ssrf_guard_blocks_unsafe_urls():
    """Reject non-HTTPS, loopback, link-local metadata, and private IP addresses."""
    assert validate_intelligence_url("https://api.osv.dev/v1/querybatch") == "https://api.osv.dev/v1/querybatch"
    for bad in (
        "http://api.osv.dev/v1/querybatch",
        "https://127.0.0.1/internal",
        "https://localhost/secret",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/admin",
    ):
        with pytest.raises(ValueError):
            validate_intelligence_url(bad)


def test_osv_batch_query_hydration_and_cache_dedup(monkeypatch):
    """OSVProvider.query_batch chunks queries, skips unchanged modified IDs, and hydrates new advisories."""
    monkeypatch.setattr(settings, "ENABLE_OSV", True)
    calls: List[Dict[str, Any]] = []

    def handler(method, url, body, params, headers):
        if url.endswith("/querybatch"):
            queries = body["queries"]
            results = []
            for q in queries:
                pkg = q["package"]["name"]
                if pkg == "lodash":
                    results.append({"vulns": [{"id": "GHSA-jf85-cpcp-j695", "modified": "2024-06-01T00:00:00Z"}]})
                elif pkg == "requests":
                    results.append({"vulns": [{"id": "PYSEC-2024-999", "modified": "2023-01-01T00:00:00Z"}]})
                else:
                    results.append({})
            return _resp(url, 200, {"results": results})

        if url.endswith("/vulns/GHSA-jf85-cpcp-j695"):
            return _resp(
                url,
                200,
                {
                    "id": "GHSA-jf85-cpcp-j695",
                    "aliases": ["CVE-2021-23337"],
                    "summary": "Command injection in lodash template",
                    "published": "2021-02-15T00:00:00Z",
                    "modified": "2024-06-01T00:00:00Z",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {
                            "package": {"ecosystem": "npm", "name": "lodash"},
                            "ranges": [
                                {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}
                            ],
                        }
                    ],
                    "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"}],
                },
            )
        raise AssertionError(f"Unexpected URL fetched: {url}")

    monkeypatch.setattr(httpx, "Client", _mock_http_router(calls, handler))
    provider = OSVProvider(api_url="https://api.osv.dev/v1", timeout=5.0)
    records, meta, err = provider.query_batch(
        [
            {"ecosystem": "npm", "name": "lodash", "version": "4.17.20"},
            {"ecosystem": "PyPI", "name": "requests", "version": "2.31.0"},
            {"ecosystem": "npm", "name": "chalk", "version": "5.3.0"},
        ],
        cached_modified_by_id={"PYSEC-2024-999": datetime(2024, 1, 1, 0, 0, 0)},
        batch_size=2,
    )
    assert err is None
    assert meta["batch_queries"] == 2
    assert meta["hydrated_ids"] == 1  # PYSEC-2024-999 skipped because cached modified >= upstream modified
    assert len(records) == 1
    assert records[0].cve_id == "CVE-2021-23337"
    assert records[0].ecosystem == "npm"
    assert records[0].fixed_versions == ["4.17.21"]


def test_ghsa_incremental_cursor_pagination_and_withdrawn(monkeypatch):
    """GHSAProvider paginates via GraphQL cursors, normalizes ecosystems, and preserves withdrawn status."""
    monkeypatch.setattr(settings, "ENABLE_GHSA", True)
    monkeypatch.setattr(settings, "GITHUB_TOKEN", "ghp_secret_unit_test_token")
    calls: List[Dict[str, Any]] = []

    def handler(method, url, body, params, headers):
        after = (body.get("variables") or {}).get("after")
        assert headers["Authorization"] == "Bearer ghp_secret_unit_test_token"
        if after is None:
            return _resp(
                url,
                200,
                {
                    "data": {
                        "securityAdvisories": {
                            "pageInfo": {"hasNextPage": True, "endCursor": "cursor_page_2"},
                            "nodes": [
                                {
                                    "ghsaId": "GHSA-aaaa-bbbb-cccc",
                                    "summary": "Express open redirect",
                                    "severity": "HIGH",
                                    "publishedAt": "2024-05-01T10:00:00Z",
                                    "updatedAt": "2024-05-02T12:00:00Z",
                                    "withdrawnAt": None,
                                    "cvss": {"score": 7.5},
                                    "identifiers": [{"type": "CVE", "value": "CVE-2024-29041"}],
                                    "references": [{"url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"}],
                                    "vulnerabilities": {
                                        "nodes": [
                                            {
                                                "package": {"ecosystem": "NPM", "name": "express"},
                                                "vulnerableVersionRange": "< 4.19.2",
                                                "firstPatchedVersion": {"identifier": "4.19.2"},
                                            }
                                        ]
                                    },
                                }
                            ],
                        }
                    }
                },
            )
        return _resp(
            url,
            200,
            {
                "data": {
                    "securityAdvisories": {
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                        "nodes": [
                            {
                                "ghsaId": "GHSA-wwww-xxxx-yyyy",
                                "summary": "Retracted advisory",
                                "severity": "LOW",
                                "publishedAt": "2024-05-03T10:00:00Z",
                                "updatedAt": "2024-05-04T15:00:00Z",
                                "withdrawnAt": "2024-05-04T15:00:00Z",
                                "cvss": {"score": 3.1},
                                "identifiers": [{"type": "CVE", "value": "CVE-2024-99999"}],
                                "references": [],
                                "vulnerabilities": {
                                    "nodes": [
                                        {
                                            "package": {"ecosystem": "PIP", "name": "urllib3"},
                                            "vulnerableVersionRange": "< 2.2.0",
                                            "firstPatchedVersion": {"identifier": "2.2.0"},
                                        }
                                    ]
                                },
                            }
                        ],
                    }
                }
            },
        )

    monkeypatch.setattr(httpx, "Client", _mock_http_router(calls, handler))
    records, meta, err = GHSAProvider().sync_advisories(updated_since=datetime(2024, 5, 1, 0, 0, 0))
    assert err is None
    assert meta["pages_fetched"] == 2
    assert len(records) == 2
    assert records[0].ecosystem == "npm"
    assert records[0].fixed_versions == ["4.19.2"]
    assert records[1].ecosystem == "PyPI"
    assert records[1].advisory_status == "WITHDRAWN"


def test_nvd_incremental_last_modified_pagination_and_rejected(monkeypatch):
    """NVDProvider queries incremental lastMod windows, handles startIndex pagination, and marks rejected CVEs."""
    monkeypatch.setattr(settings, "ENABLE_NVD", True)
    monkeypatch.setattr(settings, "NVD_API_KEY", "nvd-secret-api-key-123")
    calls: List[Dict[str, Any]] = []

    def handler(method, url, body, params, headers):
        assert headers["apiKey"] == "nvd-secret-api-key-123"
        assert "lastModStartDate" in params and "lastModEndDate" in params
        start_idx = int(params["startIndex"])
        if start_idx == 0:
            return _resp(
                url,
                200,
                {
                    "totalResults": 2,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2024-11111",
                                "vulnStatus": "Analyzed",
                                "published": "2024-06-01T00:00:00.000",
                                "lastModified": "2024-06-02T00:00:00.000",
                                "descriptions": [{"lang": "en", "value": "Critical flaw in demo-pkg"}],
                                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                                "configurations": [
                                    {
                                        "nodes": [
                                            {
                                                "cpeMatch": [
                                                    {
                                                        "vulnerable": True,
                                                        "criteria": "cpe:2.3:a:vendor:demo-pkg:*:*:*:*:*:*:*:*",
                                                        "versionStartIncluding": "1.0.0",
                                                        "versionEndExcluding": "1.5.0",
                                                    }
                                                ]
                                            }
                                        ]
                                    }
                                ],
                                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-11111"}],
                            }
                        }
                    ],
                },
            )
        return _resp(
            url,
            200,
            {
                "totalResults": 2,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-22222",
                            "vulnStatus": "Rejected",
                            "published": "2024-06-01T00:00:00.000",
                            "lastModified": "2024-06-03T00:00:00.000",
                            "descriptions": [{"lang": "en", "value": "** REJECT ** Duplicate entry."}],
                            "metrics": {},
                            "configurations": [],
                        }
                    }
                ],
            },
        )

    monkeypatch.setattr(httpx, "Client", _mock_http_router(calls, handler))
    records, meta, err = NVDProvider().sync_modified(
        last_mod_start=datetime(2024, 6, 1, 0, 0, 0),
        results_per_page=1,
        page_delay_seconds=0.0,
    )
    assert err is None
    assert meta["pages_fetched"] == 2
    by_id = {r.cve_id: r for r in records}
    assert by_id["CVE-2024-11111"].advisory_status == "ACTIVE"
    assert by_id["CVE-2024-11111"].fixed_versions == ["1.5.0"]
    assert by_id["CVE-2024-22222"].advisory_status == "REJECTED"


def test_cisa_kev_matching_and_no_cvss_exploitation_inference(monkeypatch):
    """KEV flag applies strictly when CVE ID exists in official catalog, never from CVSS alone."""
    _reset_intelligence_tables()
    monkeypatch.setattr(settings, "ENABLE_CISA_KEV", True)

    def handler(method, url, body, params, headers):
        return _resp(
            url,
            200,
            {
                "catalogVersion": "2024.06.10",
                "dateReleased": "2024-06-10T12:00:00Z",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-55555",
                        "vendorProject": "Acme",
                        "product": "Widget",
                        "vulnerabilityName": "Acme RCE",
                        "dateAdded": "2024-06-09",
                        "dueDate": "2024-06-30",
                        "requiredAction": "Apply mitigation",
                        "knownRansomwareCampaignUse": "Known",
                        "shortDescription": "Exploited in wild.",
                    }
                ],
            },
        )

    monkeypatch.setattr(httpx, "Client", _mock_http_router([], handler))
    db = db_base.SessionLocal()
    try:
        res = sync_source(db, "cisa_kev", worker_id="test-w", trigger="manual")
        assert res["status"] == "SUCCESS"
        kev_map = repo.get_active_kev_map(db, ["CVE-2024-55555", "CVE-2024-99998"])
        assert "CVE-2024-55555" in kev_map
        assert kev_map["CVE-2024-55555"]["known_ransomware_campaign_use"] == "Known"
        # High-CVSS CVE absent from KEV catalog MUST NOT be inferred as KEV
        assert "CVE-2024-99998" not in kev_map
    finally:
        db.close()


def test_advisory_dedup_withdrawn_and_outage_preservation(monkeypatch):
    """Upserts deduplicate equivalents, exclude withdrawn records, and retain prior records across failed syncs."""
    _reset_intelligence_tables()
    db = db_base.SessionLocal()
    try:
        r1 = VulnerabilityRecord(
            cve_id="CVE-2024-7777",
            source_advisory_id="GHSA-7777-1111-2222",
            ghsa_id="GHSA-7777-1111-2222",
            ecosystem="npm",
            package_name="demo-mod",
            title="Initial title",
            severity="HIGH",
            fixed_versions=["1.2.3"],
            source="ghsa",
            advisory_status="ACTIVE",
        )
        r1_dup = VulnerabilityRecord(
            cve_id="CVE-2024-7777",
            source_advisory_id="GHSA-7777-1111-2222",
            ghsa_id="GHSA-7777-1111-2222",
            ecosystem="npm",
            package_name="demo-mod",
            title="Updated title",
            severity="CRITICAL",
            fixed_versions=["1.2.4"],
            source="ghsa",
            advisory_status="ACTIVE",
        )
        stats = repo.upsert_normalized_advisories(db, [r1, r1_dup])
        assert stats["upserted"] == 1
        active = repo.query_normalized_advisories(db, ecosystem="npm", package_name="demo-mod")
        assert len(active) == 1
        assert active[0].severity == "CRITICAL"

        # Now upstream marks the advisory WITHDRAWN -> excluded from active queries
        r1_withdrawn = VulnerabilityRecord(
            cve_id="CVE-2024-7777",
            source_advisory_id="GHSA-7777-1111-2222",
            ghsa_id="GHSA-7777-1111-2222",
            ecosystem="npm",
            package_name="demo-mod",
            title="Withdrawn title",
            severity="LOW",
            source="ghsa",
            advisory_status="WITHDRAWN",
        )
        repo.upsert_normalized_advisories(db, [r1_withdrawn])
        assert repo.query_normalized_advisories(db, ecosystem="npm", package_name="demo-mod") == []

        # Insert an active KEV record, then simulate upstream 503 outage -> existing DB cache survives!
        repo.upsert_normalized_advisories(
            db,
            [
                VulnerabilityRecord(
                    cve_id="CVE-2024-8888",
                    source_advisory_id="CVE-2024-8888",
                    ecosystem="GLOBAL",
                    package_name="CVE-2024-8888",
                    title="KEV item",
                    severity="HIGH",
                    source="cisa_kev",
                    is_kev=True,
                )
            ],
        )

        monkeypatch.setattr(httpx, "Client", _mock_http_router([], lambda m, u, b, p, h: _resp(u, 503, {"error": "down"})))
        fail_res = sync_source(db, "cisa_kev", worker_id="w-outage", trigger="manual")
        assert fail_res["status"] == "FAILED"
        # Existing records MUST remain intact
        assert "CVE-2024-8888" in repo.get_active_kev_map(db)
    finally:
        db.close()


def test_sync_lease_prevents_duplicate_concurrent_sync_and_persists(monkeypatch):
    """Two workers racing on the same source allow only one winner while the other gets SKIPPED_LOCKED."""
    _reset_intelligence_tables()
    entered_fetch = threading.Event()
    allow_finish = threading.Event()
    fetch_count = {"n": 0}
    count_lock = threading.Lock()

    def handler(method, url, body, params, headers):
        with count_lock:
            fetch_count["n"] += 1
        entered_fetch.set()
        allow_finish.wait(timeout=5.0)
        return _resp(
            url,
            200,
            {
                "catalogVersion": "2024.06.11",
                "dateReleased": "2024-06-11T00:00:00Z",
                "vulnerabilities": [{"cveID": "CVE-2024-10101", "vendorProject": "V", "product": "P"}],
            },
        )

    monkeypatch.setattr(httpx, "Client", _mock_http_router([], handler))
    results: Dict[str, Any] = {}

    def run_worker(name: str):
        wdb = db_base.SessionLocal()
        try:
            results[name] = sync_source(wdb, "cisa_kev", worker_id=name, trigger="scheduled")
        finally:
            wdb.close()

    t1 = threading.Thread(target=run_worker, args=("worker-one",))
    t1.start()
    assert entered_fetch.wait(timeout=5.0)

    # Second worker attempts sync while Worker 1 holds active lease
    t2 = threading.Thread(target=run_worker, args=("worker-two",))
    t2.start()
    t2.join(timeout=5.0)

    allow_finish.set()
    t1.join(timeout=5.0)

    assert fetch_count["n"] == 1
    assert results["worker-one"]["status"] == "SUCCESS"
    assert results["worker-two"]["status"] == "SKIPPED_LOCKED"

    # Simulate application restart via fresh SessionLocal read
    fresh_db = db_base.SessionLocal()
    try:
        report = get_intelligence_freshness_report(fresh_db)
        kev_entry = next(s for s in report["sources"] if s["source"] == "cisa_kev")
        assert kev_entry["freshness"] == "FRESH"
        assert kev_entry["records_updated"] == 1
    finally:
        fresh_db.close()


def test_freshness_classifications_and_stale_warning():
    """Verify FRESH, STALE, SYNCING, DEGRADED, UNAVAILABLE distinctions and upstream vs fetch timestamps."""
    now = datetime(2024, 6, 15, 12, 0, 0)
    assert (
        compute_effective_freshness(
            IntelligenceSourceState(
                source="osv",
                status="IDLE",
                last_success_at=now - timedelta(minutes=2),
                sync_interval_seconds=600,
                consecutive_failures=0,
            ),
            max_stale_seconds=3600,
            now=now,
        )
        == "FRESH"
    )
    assert (
        compute_effective_freshness(
            IntelligenceSourceState(
                source="nvd",
                status="IDLE",
                last_success_at=now - timedelta(hours=3),
                sync_interval_seconds=1800,
                consecutive_failures=0,
            ),
            max_stale_seconds=3600,
            now=now,
        )
        == "STALE"
    )
    assert (
        compute_effective_freshness(
            IntelligenceSourceState(
                source="ghsa",
                status="SYNCING",
                lease_expires_at=now + timedelta(minutes=3),
            ),
            max_stale_seconds=3600,
            now=now,
        )
        == "SYNCING"
    )
    assert (
        compute_effective_freshness(
            IntelligenceSourceState(
                source="osv",
                status="DEGRADED",
                last_success_at=now - timedelta(minutes=10),
                consecutive_failures=2,
            ),
            max_stale_seconds=3600,
            now=now,
        )
        == "DEGRADED"
    )
    assert (
        compute_effective_freshness(
            IntelligenceSourceState(
                source="nvd",
                status="UNAVAILABLE",
                last_success_at=None,
                consecutive_failures=1,
            ),
            max_stale_seconds=3600,
            now=now,
        )
        == "UNAVAILABLE"
    )


def test_intelligence_api_rbac_pagination_audit_and_redaction(admin_headers, monkeypatch):
    """Verify RBAC, pagination, 409 lock handling, audit logging, and strict secret redaction."""
    _reset_intelligence_tables()
    viewer_headers = create_user_and_headers("intel_viewer", role="viewer")
    analyst_headers = create_user_and_headers("intel_analyst", role="analyst")

    monkeypatch.setattr(settings, "GITHUB_TOKEN", "ghp-top-secret-must-redact")
    monkeypatch.setattr(settings, "NVD_API_KEY", "nvd-top-secret-must-redact")
    monkeypatch.setattr(settings, "NVIDIA_NIM_API_KEY", "nvapi-top-secret-must-redact")

    client = TestClient(app)

    # Unauthenticated rejected
    assert client.get("/api/v1/intelligence/status").status_code == 401
    assert client.get("/api/v1/intelligence/freshness").status_code == 401
    assert client.post("/api/v1/intelligence/sync", json={"sources": ["cisa_kev"]}).status_code == 401

    # Viewer cannot trigger manual sync
    assert client.post("/api/v1/intelligence/sync", json={"sources": ["cisa_kev"]}, headers=viewer_headers).status_code == 403

    # Unknown source -> 422
    assert client.post("/api/v1/intelligence/sync", json={"sources": ["bad_src"]}, headers=analyst_headers).status_code == 422

    # Mock CISA KEV sync triggered by authorized analyst
    monkeypatch.setattr(
        httpx,
        "Client",
        _mock_http_router(
            [],
            lambda m, u, b, p, h: _resp(
                u,
                200,
                {
                    "catalogVersion": "2024.06.12",
                    "dateReleased": "2024-06-12T00:00:00Z",
                    "vulnerabilities": [{"cveID": "CVE-2024-30303", "vendorProject": "Acme", "product": "App"}],
                },
            ),
        ),
    )
    res_sync = client.post("/api/v1/intelligence/sync", json={"sources": ["cisa_kev"]}, headers=analyst_headers)
    assert res_sync.status_code == 200
    assert res_sync.json()["results"][0]["status"] == "SUCCESS"

    # Active lease conflict -> 409
    db = db_base.SessionLocal()
    try:
        lease = repo.claim_intelligence_sync_lease(db, "cisa_kev", "other-worker", lease_seconds=120)
        assert lease is not None
        res_409 = client.post("/api/v1/intelligence/sync", json={"sources": ["cisa_kev"]}, headers=admin_headers)
        assert res_409.status_code == 409
        repo.complete_intelligence_sync_lease(db, "cisa_kev", "other-worker", lease[1])
    finally:
        db.close()

    # Check status, sources, freshness, history pagination, and zero credential exposure
    for path in (
        "/api/v1/intelligence/status",
        "/api/v1/intelligence/sources",
        "/api/v1/intelligence/freshness",
        "/api/v1/intelligence/sync-history?source=cisa_kev&limit=10&offset=0",
    ):
        r = client.get(path, headers=viewer_headers)
        assert r.status_code == 200
        dumped = json.dumps(r.json())
        assert "ghp-top-secret-must-redact" not in dumped
        assert "nvd-top-secret-must-redact" not in dumped
        assert "nvapi-top-secret-must-redact" not in dumped

    # Verify audit event created for manual sync
    audit_logs = client.get("/api/v1/audit-logs?limit=15", headers=analyst_headers).json()
    assert any(a["action"] == "intelligence_sync_triggered" for a in audit_logs)


def test_scan_npm_cyclonedx_ecosystem_missing_edges_simulator_and_monitoring(admin_headers, monkeypatch):
    """End-to-end verification of Bugs A-F: PURL detection, manifest_path, missing edges, simulator, and worker health."""
    _reset_intelligence_tables()
    client = TestClient(app)

    create_res = client.post(
        "/api/v1/projects",
        json={"name": "cdx-npm-bugs", "environment": "production", "criticality": "high"},
        headers=admin_headers,
    )
    assert create_res.status_code == 201
    proj_id = create_res.json()["id"]

    try:
        # CycloneDX SBOM with pkg:npm/lodash@4.17.20 and NO dependencies[] section
        cdx_npm = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"}
            ],
        }
        monkeypatch.setattr(settings, "ENABLE_OSV", True)

        def osv_handler(method, url, body, params, headers):
            if url.endswith("/querybatch"):
                return _resp(url, 200, {"results": [{"vulns": [{"id": "GHSA-jf85-cpcp-j695"}]}]})
            if "/vulns/" in url:
                return _resp(
                    url,
                    200,
                    {
                        "id": "GHSA-jf85-cpcp-j695",
                        "aliases": ["CVE-2021-23337"],
                        "summary": "Command injection in lodash",
                        "database_specific": {"severity": "HIGH", "cvss": {"score": 7.4}},
                        "affected": [
                            {
                                "package": {"ecosystem": "npm", "name": "lodash"},
                                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
                            }
                        ],
                    },
                )
            return _resp(url, 404, {})

        monkeypatch.setattr(httpx, "Client", _mock_http_router([], osv_handler))
        scan_res = client.post(
            f"/api/v1/projects/{proj_id}/scans",
            json={
                "input_type": "cyclonedx",
                "manifest_path": "services/frontend/package.json",
                "raw_content": json.dumps(cdx_npm),
            },
            headers=admin_headers,
        )
        assert scan_res.status_code == 202
        scan_id = scan_res.json()["scan_id"]

        # Bug A: Ecosystem must be npm, never PyPI
        report = client.get(f"/api/v1/scans/{scan_id}/report", headers=admin_headers).json()
        assert report["components"][0]["ecosystem"] == "npm"
        assert report["provenance"]["manifest_path"] == "services/frontend/package.json"
        assert report["intelligence_provenance"] is not None

        # Bug D: Missing edges -> no fabricated root-to-leaf chains, unavailable flagged
        ap = client.get(f"/api/v1/scans/{scan_id}/attack-paths", headers=admin_headers).json()
        assert ap["paths"] == []
        assert ap["relationship_evidence"] == "UNAVAILABLE"

        dep_graph = client.get(f"/api/v1/projects/{proj_id}/dependencies", headers=admin_headers).json()
        assert dep_graph["relationship_evidence"] == "UNAVAILABLE"

        # Bug E: What-if simulator validates target version constraints & labels hypothetical
        sim_bad = client.post(
            f"/api/v1/scans/{scan_id}/simulate",
            json={"action": "upgrade", "component_purl": "pkg:npm/lodash@4.17.20", "target_version": "4.17.19"},
            headers=admin_headers,
        )
        assert sim_bad.status_code == 200
        assert sim_bad.json()["is_hypothetical"] is True
        assert sim_bad.json()["mitigated_count"] == 0
        assert sim_bad.json()["unmitigated_count"] >= 1

        sim_good = client.post(
            f"/api/v1/scans/{scan_id}/simulate",
            json={"action": "upgrade", "component_purl": "pkg:npm/lodash@4.17.20", "target_version": "4.17.21"},
            headers=admin_headers,
        )
        assert sim_good.status_code == 200
        assert sim_good.json()["mitigated_count"] >= 1
        assert sim_good.json()["is_hypothetical"] is True

        # Persisted findings & scan score MUST remain unmodified after simulation
        report_after = client.get(f"/api/v1/scans/{scan_id}/report", headers=admin_headers).json()
        assert len(report_after["findings"]) == len(report["findings"])
        assert report_after["summary"]["overall_score"] == report["summary"]["overall_score"]

        # Bug F: Monitoring status reports inactive when background worker isn't running, even with scan history
        monkeypatch.setattr(scan_worker, "is_alive", lambda: False)
        mon = client.get(f"/api/v1/monitoring/{proj_id}/status", headers=admin_headers).json()
        assert mon["has_scan_history"] is True
        assert mon["is_active"] is False
        assert "Worker Inactive" in mon["status_label"]
        assert "intelligence_status" in mon
    finally:
        _cleanup_project(proj_id)


def test_scan_succeeds_on_external_outage_and_records_degraded_provenance(monkeypatch):
    """Scan still finishes COMPLETED using local intelligence when OSV/external feeds time out."""
    _reset_intelligence_tables()
    db = db_base.SessionLocal()
    proj = repo.create_project(db, "org_default", name="resilient-proj", environment="production")
    proj_id = proj.id
    try:
        req_txt = "requests==2.31.0\n"
        scan = repo.create_scan(db, proj_id, input_format="requirements_txt", source="upload")
        job = repo.create_scan_job(db, scan_id=scan.id, project_id=proj_id, raw_content=req_txt)
        claimed_job = repo.claim_scan_job(db, job.id, "worker-resilient")
        assert claimed_job is not None
        lease = repo.ScanLease(
            job_id=str(claimed_job.id),
            scan_id=str(claimed_job.scan_id),
            worker_id="worker-resilient",
            lease_generation=int(claimed_job.lease_generation),
            lease_seconds=int(settings.SCAN_JOB_LEASE_SECONDS),
        )

        def timeout_handler(method, url, body, params, headers):
            raise httpx.ReadTimeout("simulated upstream outage")

        monkeypatch.setattr(httpx, "Client", _mock_http_router([], timeout_handler))
        run_scan(scan.id, req_txt, db, lease=lease)
        db.expire_all()

        refreshed = repo.get_scan(db, scan.id)
        assert refreshed.status == "COMPLETED"
        prov = refreshed.intelligence_provenance or {}
        assert prov.get("live_osv_error")
        assert prov.get("overall_freshness") in ("DEGRADED", "STALE", "UNAVAILABLE")
    finally:
        db.close()
        _cleanup_project(proj_id)


def test_versioning_pep440_and_no_invented_fixes():
    """Verify PEP 440 + SemVer constraint evaluation and rejection when fixed versions are absent."""
    assert is_target_version_safe("2.32.0", ["<2.32.0"], ["2.32.0"], "PyPI")[0] is True
    assert is_target_version_safe("2.31.5", ["<2.32.0"], ["2.32.0"], "PyPI")[0] is False
    # Never invent a fix if fixed_versions is empty
    assert is_target_version_safe("9.9.9", ["<5.0.0"], [], "npm")[0] is False
    assert pick_primary_fixed_version(["4.17.21", "4.17.25"], "npm") == "4.17.21"


def test_additive_sqlite_migration_preserves_data_and_creates_intel_tables(tmp_path):
    """Running init_db() on an older SQLite database preserves existing rows and creates intelligence tables."""
    legacy_path = tmp_path / "legacy_pre_intel.db"
    eng = create_engine(f"sqlite:///{legacy_path}", connect_args={"check_same_thread": False})
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE organizations (id VARCHAR PRIMARY KEY, name VARCHAR NOT NULL, slug VARCHAR UNIQUE, created_at DATETIME)"))
        conn.execute(text("CREATE TABLE projects (id VARCHAR PRIMARY KEY, organization_id VARCHAR NOT NULL, owner_id VARCHAR, name VARCHAR NOT NULL, repo_url VARCHAR, environment VARCHAR, criticality VARCHAR, created_at DATETIME, updated_at DATETIME, archived_at DATETIME)"))
        conn.execute(
            text(
                "CREATE TABLE scans (id VARCHAR PRIMARY KEY, project_id VARCHAR NOT NULL, created_by VARCHAR, status VARCHAR, "
                "input_format VARCHAR, input_ecosystem VARCHAR, source VARCHAR, sbom_hash VARCHAR, spec_version VARCHAR, "
                "serial_number VARCHAR, provenance JSON, overall_score FLOAT, risk_level VARCHAR, confidence FLOAT, "
                "data_quality VARCHAR, policy_decision VARCHAR, metrics_breakdown JSON, total_components INTEGER, "
                "vulnerable_count INTEGER, suspicious_count INTEGER, outdated_count INTEGER, error_code VARCHAR, "
                "error_message VARCHAR, started_at DATETIME, completed_at DATETIME, created_at DATETIME)"
            )
        )
        conn.execute(text("INSERT INTO organizations (id, name, slug) VALUES ('org_1', 'Org One', 'org-one')"))
        conn.execute(text("INSERT INTO projects (id, organization_id, name, environment, criticality) VALUES ('prj_1', 'org_1', 'KeepMe', 'production', 'high')"))
        conn.execute(text("INSERT INTO scans (id, project_id, status, overall_score) VALUES ('scn_1', 'prj_1', 'COMPLETED', 42.5)"))

    try:
        db_base.init_db(eng)
        insp = inspect(eng)
        tables = set(insp.get_table_names())
        assert {"vulnerability_advisories", "intelligence_source_states", "intelligence_sync_history"} <= tables
        scan_cols = {c["name"] for c in insp.get_columns("scans")}
        assert "intelligence_provenance" in scan_cols

        with eng.connect() as conn:
            proj_name = conn.execute(text("SELECT name FROM projects WHERE id = 'prj_1'")).scalar()
            scan_score = conn.execute(text("SELECT overall_score FROM scans WHERE id = 'scn_1'")).scalar()
            assert proj_name == "KeepMe"
            assert scan_score == 42.5
    finally:
        eng.dispose()


def test_monotonic_advisory_upsert_supersedes_older_and_rejects_stale_overwrite():
    """Newer advisory revisions supersede older records & preserve revision history; older payloads never overwrite."""
    _reset_intelligence_tables()
    db = db_base.SessionLocal()
    try:
        t1 = datetime(2026, 6, 1, 0, 0, 0)
        t2 = datetime(2026, 6, 10, 0, 0, 0)
        t3 = datetime(2026, 6, 15, 0, 0, 0)

        # Insert initial revision at T2
        res_init = repo.upsert_normalized_advisories(
            db,
            [
                VulnerabilityRecord(
                    cve_id="CVE-2099-1001",
                    source_advisory_id="GHSA-9999-aaaa-0001",
                    ghsa_id="GHSA-9999-aaaa-0001",
                    osv_id="GHSA-9999-aaaa-0001",
                    aliases=["CVE-2099-1001"],
                    ecosystem="npm",
                    package_name="acme-widget",
                    title="Synthetic revision T2",
                    severity="CRITICAL",
                    cvss_score=9.4,
                    affected_versions=["<2.4.0"],
                    affected_ranges=[{"introduced": "1.0.0", "fixed": "2.4.0"}],
                    fixed_versions=["2.4.0"],
                    source="osv",
                    source_updated_at=t2,
                )
            ],
        )
        assert res_init["upserted"] == 1
        assert res_init["skipped_stale"] == 0

        # Attempt to overwrite with older T1 revision and untimestamped payload -> both must be rejected
        res_older = repo.upsert_normalized_advisories(
            db,
            [
                VulnerabilityRecord(
                    cve_id="CVE-2099-1001",
                    source_advisory_id="GHSA-9999-aaaa-0001",
                    ghsa_id="GHSA-9999-aaaa-0001",
                    osv_id="GHSA-9999-aaaa-0001",
                    aliases=["CVE-2099-1001"],
                    ecosystem="npm",
                    package_name="acme-widget",
                    title="Stale revision T1",
                    severity="LOW",
                    cvss_score=2.0,
                    affected_versions=["<2.1.0"],
                    affected_ranges=[{"introduced": "1.0.0", "fixed": "2.1.0"}],
                    fixed_versions=["2.1.0"],
                    source="osv",
                    source_updated_at=t1,
                )
            ],
        )
        assert res_older["upserted"] == 0
        assert res_older["skipped_stale"] == 1

        res_untimed = repo.upsert_normalized_advisories(
            db,
            [
                VulnerabilityRecord(
                    cve_id="CVE-2099-1001",
                    source_advisory_id="GHSA-9999-aaaa-0001",
                    ecosystem="npm",
                    package_name="acme-widget",
                    title="Untimed fallback overwrite attempt",
                    severity="LOW",
                    fixed_versions=["1.9.0"],
                    source="osv",
                    source_updated_at=None,
                )
            ],
        )
        assert res_untimed["upserted"] == 0
        assert res_untimed["skipped_stale"] == 1

        row_mid = (
            db.query(VulnerabilityAdvisory)
            .filter(VulnerabilityAdvisory.source_advisory_id == "GHSA-9999-aaaa-0001")
            .first()
        )
        assert row_mid.fixed_versions == ["2.4.0"]
        assert row_mid.severity == "CRITICAL"
        assert row_mid.source_updated_at == t2

        # Apply newer T3 revision -> replaces active fixed version cleanly & appends T2 to revision_history
        res_newer = repo.upsert_normalized_advisories(
            db,
            [
                VulnerabilityRecord(
                    cve_id="CVE-2099-1001",
                    source_advisory_id="GHSA-9999-aaaa-0001",
                    ghsa_id="GHSA-9999-aaaa-0001",
                    osv_id="GHSA-9999-aaaa-0001",
                    aliases=["CVE-2099-1001"],
                    ecosystem="npm",
                    package_name="acme-widget",
                    title="Authoritative revision T3",
                    severity="CRITICAL",
                    cvss_score=9.8,
                    affected_versions=["<2.5.0"],
                    affected_ranges=[{"introduced": "1.0.0", "fixed": "2.5.0"}],
                    fixed_versions=["2.5.0"],
                    source="osv",
                    source_updated_at=t3,
                )
            ],
        )
        assert res_newer["upserted"] == 1
        assert res_newer["skipped_stale"] == 0

        db.expire_all()
        row_final = (
            db.query(VulnerabilityAdvisory)
            .filter(VulnerabilityAdvisory.source_advisory_id == "GHSA-9999-aaaa-0001")
            .first()
        )
        assert row_final.fixed_versions == ["2.5.0"]
        assert row_final.source_updated_at == t3
        history = (row_final.raw_metadata or {}).get("revision_history") or []
        assert len(history) == 1
        assert history[0]["fixed_versions"] == ["2.4.0"]
        assert (row_final.raw_metadata or {}).get("revision_count") == 2
    finally:
        db.close()
        _reset_intelligence_tables()


def test_reconciliation_supersedes_same_source_revision_preserves_independent_sources_and_demotes_local(monkeypatch):
    """Same-source revisions supersede cleanly, independent cross-source timestamps never erase each other, and local fixtures stay fallback-only."""
    from app.engine.intelligence.local import LocalProvider
    from app.engine.intelligence.sync_service import enrich_scan_with_intelligence
    from app.engine.remediation.remediation_engine import generate_remediation
    from app.schemas.components import CanonicalComponent

    _reset_intelligence_tables()
    db = db_base.SessionLocal()
    try:
        t_older = datetime(2026, 6, 1, 0, 0, 0)
        t_newer = datetime(2026, 6, 12, 0, 0, 0)

        repo.upsert_normalized_advisories(
            db,
            [
                # OSV advisory at later mirror timestamp t_newer holding 3.0.0
                VulnerabilityRecord(
                    cve_id="CVE-2099-2002",
                    source_advisory_id="GHSA-9999-bbbb-0002",
                    ghsa_id="GHSA-9999-bbbb-0002",
                    osv_id="GHSA-9999-bbbb-0002",
                    aliases=["CVE-2099-2002"],
                    ecosystem="npm",
                    package_name="acme-widget",
                    title="OSV advisory revision",
                    severity="HIGH",
                    affected_versions=[">=2.0.0, <3.0.0"],
                    affected_ranges=[{"introduced": "2.0.0", "fixed": "3.0.0"}],
                    fixed_versions=["3.0.0"],
                    source="osv",
                    source_updated_at=t_newer,
                ),
                # Direct GHSA advisory with earlier source timestamp t_older but stricter 3.2.0 fix
                # (must NOT be dropped via cross-source timestamp comparison!)
                VulnerabilityRecord(
                    cve_id="CVE-2099-2002",
                    source_advisory_id="GHSA-9999-bbbb-0002",
                    ghsa_id="GHSA-9999-bbbb-0002",
                    aliases=["CVE-2099-2002"],
                    ecosystem="npm",
                    package_name="acme-widget",
                    title="GHSA advisory revision",
                    severity="HIGH",
                    affected_versions=[">=2.0.0, <3.2.0"],
                    fixed_versions=["3.2.0"],
                    source="ghsa",
                    source_updated_at=t_older,
                ),
                # Withdrawn upstream advisory must block stale local fixture resurrection
                VulnerabilityRecord(
                    cve_id="CVE-2099-2099",
                    source_advisory_id="GHSA-9999-with-2099",
                    ghsa_id="GHSA-9999-with-2099",
                    aliases=["CVE-2099-2099"],
                    ecosystem="npm",
                    package_name="acme-widget",
                    title="Withdrawn false positive",
                    severity="CRITICAL",
                    affected_versions=["<9.0.0"],
                    fixed_versions=["9.0.0"],
                    source="osv",
                    advisory_status="WITHDRAWN",
                    source_updated_at=t_newer,
                ),
            ],
        )

        # Synthetic local fixtures should be strictly fallback-only
        monkeypatch.setattr(
            LocalProvider,
            "get_vulnerabilities",
            lambda self, ecosystem, name, version: (
                [
                    VulnerabilityRecord(
                        cve_id="CVE-2099-2002",
                        source_advisory_id="CVE-2099-2002",
                        aliases=["GHSA-9999-bbbb-0002"],
                        ecosystem="npm",
                        package_name="acme-widget",
                        title="Local fixture stale fixed version",
                        severity="MEDIUM",
                        affected_versions=["<2.5.0"],
                        fixed_versions=["2.5.0"],
                        source="local",
                    ),
                    VulnerabilityRecord(
                        cve_id="CVE-2099-2099",
                        source_advisory_id="CVE-2099-2099",
                        ecosystem="npm",
                        package_name="acme-widget",
                        title="Local fixture for withdrawn CVE",
                        severity="CRITICAL",
                        affected_versions=["<9.0.0"],
                        fixed_versions=["9.0.0"],
                        source="local",
                    ),
                ]
                if name.lower() == "acme-widget"
                else []
            ),
        )
        monkeypatch.setattr(settings, "ENABLE_OSV", False)
        monkeypatch.setattr(settings, "ENABLE_NVD", False)
        monkeypatch.setattr(settings, "ENABLE_CVE_CNA", False)

        comp = CanonicalComponent(
            name="acme-widget",
            version="2.1.0",
            ecosystem="npm",
            purl="pkg:npm/acme-widget@2.1.0",
            scope="runtime",
            is_direct=True,
        )
        findings, _ = enrich_scan_with_intelligence(db, [comp])
        assert len(findings) == 1
        f = findings[0]
        assert f["cve_id"] == "CVE-2099-2002"
        # Both independent sources remain preserved; constraint solver resolves 3.0.0 vs 3.2.0 to 3.2.0; local 2.5.0 is demoted
        assert set(f["evidence"]["authoritative_sources"]) == {"ghsa", "osv"}
        assert f["evidence"]["fixed_versions"] == ["3.2.0"]
        assert f["evidence"]["source_conflict"]["has_conflict"] is True
        assert f["evidence"]["source_conflict"]["fixed_versions_by_source"] == {"ghsa": ["3.2.0"], "osv": ["3.0.0"]}
        assert f["evidence"]["using_local_fallback"] is False
        reasons = {rev.get("superseded_reason") for rev in f["evidence"]["superseded_revisions"]}
        assert "local_fixture_overridden_by_upstream" in reasons

        rem = generate_remediation(findings, manifest_path="package.json", input_format="package_json")
        assert rem[0]["remediation"]["target_version"] == "3.2.0"
        assert rem[0]["remediation"]["commands"] == ["npm install acme-widget@3.2.0"]
    finally:
        db.close()
        _reset_intelligence_tables()


def test_cross_source_conflict_preserves_uncertainty_and_evaluates_constraints(monkeypatch):
    """Genuine cross-source fixed-version conflicts stay visible and avoid arbitrary selection when unprovable."""
    from app.engine.intelligence.local import LocalProvider
    from app.engine.intelligence.sync_service import enrich_scan_with_intelligence
    from app.engine.remediation.remediation_engine import generate_remediation
    from app.schemas.components import CanonicalComponent

    _reset_intelligence_tables()
    monkeypatch.setattr(LocalProvider, "get_vulnerabilities", lambda self, ecosystem, name, version: [])
    monkeypatch.setattr(settings, "ENABLE_OSV", False)
    monkeypatch.setattr(settings, "ENABLE_GHSA", False)
    monkeypatch.setattr(settings, "ENABLE_NVD", False)
    monkeypatch.setattr(settings, "ENABLE_CVE_CNA", False)

    db = db_base.SessionLocal()
    try:
        t_same = datetime(2026, 6, 10, 0, 0, 0)
        repo.upsert_normalized_advisories(
            db,
            [
                # Case A: distinct authorities disagree on fixed version without verifiable range bounds -> unresolved (None)
                VulnerabilityRecord(
                    cve_id="CVE-2099-3003",
                    source_advisory_id="PYSEC-2099-001",
                    osv_id="PYSEC-2099-001",
                    aliases=["CVE-2099-3003", "GHSA-9999-cccc-0003"],
                    ecosystem="PyPI",
                    package_name="acme-py-unresolved",
                    title="OSV advisory without range bounds",
                    severity="HIGH",
                    affected_versions=["1.0.0"],
                    affected_ranges=[],
                    fixed_versions=["2.0.0"],
                    source="osv",
                    source_updated_at=t_same,
                ),
                VulnerabilityRecord(
                    cve_id="CVE-2099-3003",
                    source_advisory_id="GHSA-9999-cccc-0003",
                    ghsa_id="GHSA-9999-cccc-0003",
                    aliases=["CVE-2099-3003"],
                    ecosystem="PyPI",
                    package_name="acme-py-unresolved",
                    title="GHSA advisory without range bounds",
                    severity="HIGH",
                    affected_versions=["1.0.0"],
                    affected_ranges=[],
                    fixed_versions=["2.1.0"],
                    source="ghsa",
                    source_updated_at=t_same,
                ),
                # Case B: distinct authorities disagree on fixed version WITH explicit verifiable ranges -> 2.3.0 satisfies both
                VulnerabilityRecord(
                    cve_id="CVE-2099-4004",
                    source_advisory_id="CVE-2099-4004",
                    aliases=["CVE-2099-4004"],
                    ecosystem="GLOBAL",
                    package_name="acme-py-bounded",
                    title="NVD narrower fixed claim",
                    severity="HIGH",
                    affected_ranges=[{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    fixed_versions=["2.0.0"],
                    source="nvd",
                    source_updated_at=t_same,
                ),
                VulnerabilityRecord(
                    cve_id="CVE-2099-4004",
                    source_advisory_id="GHSA-9999-dddd-0004",
                    ghsa_id="GHSA-9999-dddd-0004",
                    aliases=["CVE-2099-4004"],
                    ecosystem="PyPI",
                    package_name="acme-py-bounded",
                    title="GHSA stricter fixed claim",
                    severity="HIGH",
                    affected_versions=[">=1.0.0, <2.3.0"],
                    fixed_versions=["2.3.0"],
                    source="ghsa",
                    source_updated_at=t_same,
                ),
            ],
        )

        comps = [
            CanonicalComponent(name="acme-py-unresolved", version="1.0.0", ecosystem="PyPI", purl="pkg:pypi/acme-py-unresolved@1.0.0", scope="runtime", is_direct=True),
            CanonicalComponent(name="acme-py-bounded", version="1.0.0", ecosystem="PyPI", purl="pkg:pypi/acme-py-bounded@1.0.0", scope="runtime", is_direct=True),
        ]
        findings, prov = enrich_scan_with_intelligence(db, comps)
        by_cve = {f["cve_id"]: f for f in findings}
        assert prov["reconciled_with_conflicts"] == 2

        f_unres = by_cve["CVE-2099-3003"]
        assert f_unres["evidence"]["source_conflict"]["has_conflict"] is True
        assert f_unres["evidence"]["source_conflict"]["resolution"] == "UNRESOLVED_CONFLICT"
        assert f_unres["evidence"]["source_conflict"]["fixed_versions_by_source"] == {"ghsa": ["2.1.0"], "osv": ["2.0.0"]}
        assert f_unres["evidence"]["fixed_versions"] == []
        assert any("conflict" in u.lower() for u in f_unres["evidence"]["uncertainty"])

        f_bound = by_cve["CVE-2099-4004"]
        assert f_bound["evidence"]["source_conflict"]["has_conflict"] is True
        assert f_bound["evidence"]["source_conflict"]["resolution"] == "ALL_CONSTRAINTS_SATISFIED"
        assert f_bound["evidence"]["fixed_versions"] == ["2.3.0"]
        assert any("disagreement" in u.lower() for u in f_bound["evidence"]["uncertainty"])

        rem = generate_remediation(findings, manifest_path="requirements.txt", input_format="requirements_txt")
        rem_by_cve = {r["cve_id"]: r for r in rem}
        assert rem_by_cve["CVE-2099-3003"]["remediation"]["target_version"] is None
        assert rem_by_cve["CVE-2099-3003"]["remediation"]["commands"] == []
        assert rem_by_cve["CVE-2099-3003"]["remediation"]["conflict_detected"] is True
        assert rem_by_cve["CVE-2099-4004"]["remediation"]["target_version"] == "2.3.0"
        assert rem_by_cve["CVE-2099-4004"]["remediation"]["commands"] == ["pip install acme-py-bounded==2.3.0"]
    finally:
        db.close()
        _reset_intelligence_tables()


def test_stale_cache_refreshes_expired_entries_and_touches_unchanged(monkeypatch):
    """Stale cached OSV records trigger re-hydration while fresh unchanged entries update validation timestamp only."""
    from app.engine.intelligence.local import LocalProvider
    from app.engine.intelligence.sync_service import enrich_scan_with_intelligence
    from app.schemas.components import CanonicalComponent

    _reset_intelligence_tables()
    monkeypatch.setattr(LocalProvider, "get_vulnerabilities", lambda self, ecosystem, name, version: [])
    monkeypatch.setattr(settings, "ENABLE_OSV", True)
    monkeypatch.setattr(settings, "ENABLE_GHSA", False)
    monkeypatch.setattr(settings, "ENABLE_NVD", False)
    monkeypatch.setattr(settings, "ENABLE_CVE_CNA", False)
    monkeypatch.setattr(settings, "INTELLIGENCE_MAX_STALE_SECONDS", 1800)

    db = db_base.SessionLocal()
    calls: List[Dict[str, Any]] = []
    try:
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        t_mod = datetime(2026, 5, 1, 0, 0, 0)
        t_new = datetime(2026, 6, 20, 0, 0, 0)

        repo.upsert_normalized_advisories(
            db,
            [
                # Stale validation timestamp (> 1800s old)
                VulnerabilityRecord(
                    cve_id="CVE-2099-5005",
                    source_advisory_id="GHSA-9999-eeee-0005",
                    ghsa_id="GHSA-9999-eeee-0005",
                    osv_id="GHSA-9999-eeee-0005",
                    ecosystem="npm",
                    package_name="acme-stale",
                    severity="HIGH",
                    affected_ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    fixed_versions=["1.2.0"],
                    source="osv",
                    source_updated_at=t_mod,
                    last_fetched_at=now - timedelta(hours=3),
                    last_validated_at=now - timedelta(hours=3),
                ),
                # Fresh validation timestamp (< 1800s old)
                VulnerabilityRecord(
                    cve_id="CVE-2099-6006",
                    source_advisory_id="GHSA-9999-ffff-0006",
                    ghsa_id="GHSA-9999-ffff-0006",
                    osv_id="GHSA-9999-ffff-0006",
                    ecosystem="npm",
                    package_name="acme-fresh",
                    severity="MEDIUM",
                    affected_ranges=[{"introduced": "1.0.0", "fixed": "4.0.0"}],
                    fixed_versions=["4.0.0"],
                    source="osv",
                    source_updated_at=t_mod,
                    last_fetched_at=now - timedelta(minutes=2),
                    last_validated_at=now - timedelta(minutes=2),
                ),
            ],
        )

        old_fresh_val = (
            db.query(VulnerabilityAdvisory.last_validated_at)
            .filter(VulnerabilityAdvisory.source_advisory_id == "GHSA-9999-ffff-0006")
            .scalar()
        )

        def osv_handler(method, url, body, params, headers):
            if url.endswith("/querybatch"):
                return _resp(
                    url,
                    200,
                    {
                        "results": [
                            {"vulns": [{"id": "GHSA-9999-eeee-0005", "modified": "2026-05-01T00:00:00Z"}]},
                            {"vulns": [{"id": "GHSA-9999-ffff-0006", "modified": "2026-05-01T00:00:00Z"}]},
                        ]
                    },
                )
            if url.endswith("/GHSA-9999-eeee-0005"):
                return _resp(
                    url,
                    200,
                    {
                        "id": "GHSA-9999-eeee-0005",
                        "modified": "2026-06-20T00:00:00Z",
                        "aliases": ["CVE-2099-5005"],
                        "database_specific": {"severity": "HIGH"},
                        "affected": [
                            {
                                "package": {"ecosystem": "npm", "name": "acme-stale"},
                                "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.5"}]}],
                            }
                        ],
                    },
                )
            raise AssertionError(f"Unexpected hydration fetch for fresh unchanged advisory: {url}")

        monkeypatch.setattr(httpx, "Client", _mock_http_router(calls, osv_handler))
        comps = [
            CanonicalComponent(name="acme-stale", version="1.1.0", ecosystem="npm", purl="pkg:npm/acme-stale@1.1.0", scope="runtime", is_direct=True),
            CanonicalComponent(name="acme-fresh", version="2.0.0", ecosystem="npm", purl="pkg:npm/acme-fresh@2.0.0", scope="runtime", is_direct=True),
        ]
        findings, prov = enrich_scan_with_intelligence(db, comps)

        # Only stale advisory triggered GET /vulns/...; fresh unchanged entry touched validation timestamp instead
        get_urls = [c["url"] for c in calls if c["method"] == "GET"]
        assert get_urls == [f"{settings.OSV_API_URL.rstrip('/')}/vulns/GHSA-9999-eeee-0005"]

        db.expire_all()
        fresh_row = (
            db.query(VulnerabilityAdvisory)
            .filter(VulnerabilityAdvisory.source_advisory_id == "GHSA-9999-ffff-0006")
            .first()
        )
        assert fresh_row.last_validated_at > old_fresh_val
        stale_row = (
            db.query(VulnerabilityAdvisory)
            .filter(VulnerabilityAdvisory.source_advisory_id == "GHSA-9999-eeee-0005")
            .first()
        )
        assert stale_row.fixed_versions == ["1.2.5"]
        assert stale_row.source_updated_at == t_new

        by_cve = {f["cve_id"]: f for f in findings}
        assert by_cve["CVE-2099-5005"]["evidence"]["fixed_versions"] == ["1.2.5"]
        assert by_cve["CVE-2099-6006"]["evidence"]["fixed_versions"] == ["4.0.0"]
        assert prov["sources"]["osv"]["status"] == "FRESH"
    finally:
        db.close()
        _reset_intelligence_tables()


def test_targeted_revalidation_discovers_ghsa_nvd_cna_across_frozen_cursors_and_caches_repeats(monkeypatch):
    """
    Targeted revalidation fetches GHSA, NVD, and CVE CNA for OSV-discovered IDs/aliases without altering
    global incremental cursors, preserves independent per-source timestamps, avoids repeat scan API spam,
    and distinguishes NO_CONFLICT_CONFIRMED vs INCOMPLETE_SOURCE_COVERAGE vs UNRESOLVED/RESOLVED conflicts.
    """
    from app.engine.intelligence.local import LocalProvider
    from app.engine.intelligence.sync_service import enrich_scan_with_intelligence
    from app.engine.remediation.remediation_engine import generate_remediation
    from app.schemas.components import CanonicalComponent

    _reset_intelligence_tables()
    monkeypatch.setattr(LocalProvider, "get_vulnerabilities", lambda self, ecosystem, name, version: [])
    monkeypatch.setattr(settings, "ENABLE_OSV", True)
    monkeypatch.setattr(settings, "ENABLE_GHSA", True)
    monkeypatch.setattr(settings, "ENABLE_NVD", True)
    monkeypatch.setattr(settings, "ENABLE_CVE_CNA", True)
    monkeypatch.setattr(settings, "GITHUB_TOKEN", "ghp-targeted-test-token")
    monkeypatch.setattr(settings, "NVD_API_KEY", "nvd-targeted-test-key")
    monkeypatch.setattr(settings, "TARGETED_REFRESH_TTL_SECONDS", 900)

    db = db_base.SessionLocal()
    calls: List[Dict[str, Any]] = []
    try:
        # Simulate GHSA and NVD incremental cursors ALREADY advanced beyond older advisory updates
        ghsa_state = db.query(IntelligenceSourceState).filter(IntelligenceSourceState.source == "ghsa").first()
        nvd_state = db.query(IntelligenceSourceState).filter(IntelligenceSourceState.source == "nvd").first()
        frozen_ghsa_cursor = "2026-12-12T00:40:37Z"
        frozen_nvd_cursor = "2026-12-12T12:46:20Z"
        ghsa_state.source_cursor = frozen_ghsa_cursor
        nvd_state.source_cursor = frozen_nvd_cursor
        db.commit()

        # Synthetic multi-source scenario:
        # - Incremental GHSA sync yields 0 nodes
        # - OSV has November 4 modified timestamp with fixed=["4.2.0"] (<4.2.0)
        # - GHSA has October 20 updatedAt with fixed=["4.2.1"] (<4.2.1)
        # - CVE CNA has October 15 dateUpdated with lessThan="4.2.1"
        # - NVD has CVE record without parsed fixed version
        def multi_source_handler(method, url, body, params, headers):
            if "api.osv.dev" in url and url.endswith("/querybatch"):
                return _resp(
                    url,
                    200,
                    {"results": [{"vulns": [{"id": "GHSA-8888-tgt1-0001", "modified": "2026-11-04T03:15:10Z"}]}]},
                )
            if "api.osv.dev" in url and "/vulns/GHSA-8888-tgt1-0001" in url:
                return _resp(
                    url,
                    200,
                    {
                        "id": "GHSA-8888-tgt1-0001",
                        "modified": "2026-11-04T03:15:10Z",
                        "aliases": ["CVE-2099-8801"],
                        "summary": "OSV older fix claim",
                        "database_specific": {"severity": "HIGH"},
                        "affected": [
                            {
                                "package": {"ecosystem": "npm", "name": "acme-targeted"},
                                "ranges": [{"type": "SEMVER", "events": [{"introduced": "3.0.0"}, {"fixed": "4.2.0"}]}],
                            }
                        ],
                    },
                )
            if "api.github.com/graphql" in url:
                vars_obj = (body or {}).get("variables") or {}
                if "updatedSince" in vars_obj:
                    return _resp(url, 200, {"data": {"securityAdvisories": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []}}})
                if vars_obj.get("ghsaId") == "GHSA-8888-tgt1-0001":
                    return _resp(
                        url,
                        200,
                        {
                            "data": {
                                "securityAdvisory": {
                                    "ghsaId": "GHSA-8888-tgt1-0001",
                                    "summary": "GHSA updated advisory",
                                    "severity": "HIGH",
                                    "publishedAt": "2026-10-01T00:00:00Z",
                                    "updatedAt": "2026-10-20T09:00:00Z",
                                    "withdrawnAt": None,
                                    "cvss": {"score": 7.8},
                                    "identifiers": [{"type": "CVE", "value": "CVE-2099-8801"}],
                                    "references": [{"url": "https://github.com/advisories/GHSA-8888-tgt1-0001"}],
                                    "vulnerabilities": {
                                        "nodes": [
                                            {
                                                "package": {"ecosystem": "NPM", "name": "acme-targeted"},
                                                "vulnerableVersionRange": ">= 3.0.0, < 4.2.1",
                                                "firstPatchedVersion": {"identifier": "4.2.1"},
                                                "updatedAt": "2026-10-20T09:00:00Z",
                                            }
                                        ]
                                    },
                                }
                            }
                        },
                    )
            if "services.nvd.nist.gov" in url and (params or {}).get("cveId") == "CVE-2099-8801":
                return _resp(
                    url,
                    200,
                    {
                        "totalResults": 1,
                        "vulnerabilities": [
                            {
                                "cve": {
                                    "id": "CVE-2099-8801",
                                    "vulnStatus": "Analyzed",
                                    "published": "2026-10-01T00:00:00.000",
                                    "lastModified": "2026-10-16T10:00:00.000",
                                    "descriptions": [{"lang": "en", "value": "NVD description"}],
                                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.8, "baseSeverity": "HIGH"}}]},
                                    "configurations": [],
                                }
                            }
                        ],
                    },
                )
            if "cveawg.mitre.org/api/cve/CVE-2099-8801" in url:
                return _resp(
                    url,
                    200,
                    {
                        "cveMetadata": {
                            "cveId": "CVE-2099-8801",
                            "state": "PUBLISHED",
                            "datePublished": "2026-10-01T00:00:00.000Z",
                            "dateUpdated": "2026-10-15T18:30:00.000Z",
                        },
                        "containers": {
                            "cna": {
                                "providerMetadata": {"shortName": "SyntheticCNA", "orgId": "org-cna-1"},
                                "title": "CNA updated advisory",
                                "descriptions": [{"lang": "en", "value": "OpenJS-style CNA record requiring 4.2.1"}],
                                "metrics": [{"cvssV3_1": {"baseScore": 7.8, "baseSeverity": "HIGH"}}],
                                "affected": [
                                    {
                                        "packageName": "acme-targeted",
                                        "packageURL": "pkg:npm/acme-targeted",
                                        "defaultStatus": "unaffected",
                                        "versions": [
                                            {"version": "3.0.0", "lessThan": "4.2.1", "status": "affected", "versionType": "semver"},
                                            {"version": "4.2.1", "status": "unaffected"},
                                        ],
                                    }
                                ],
                            }
                        },
                    },
                )
            return _resp(url, 404, {})

        monkeypatch.setattr(httpx, "Client", _mock_http_router(calls, multi_source_handler))

        # 1. Confirm global incremental GHSA sync returns 0 records without resetting cursor
        inc_res = sync_source(db, "ghsa", worker_id="test-ghsa-inc", trigger="scheduled")
        assert inc_res["records_fetched"] == 0

        comp = CanonicalComponent(
            name="acme-targeted",
            version="4.0.0",
            ecosystem="npm",
            purl="pkg:npm/acme-targeted@4.0.0",
            scope="runtime",
            is_direct=True,
        )
        findings, prov = enrich_scan_with_intelligence(db, [comp])
        assert len(findings) == 1
        ev = findings[0]["evidence"]

        # Independent source identities preserved even though OSV's Nov 4 timestamp > CNA's Oct 15 / GHSA's Oct 20
        assert {"osv", "ghsa", "cve_cna", "nvd"} <= set(ev["authoritative_sources"])
        assert ev["fixed_versions"] == ["4.2.1"]
        assert ev["source_conflict"]["has_conflict"] is True
        assert ev["source_conflict"]["resolution"] == "ALL_CONSTRAINTS_SATISFIED"
        assert ev["source_conflict"]["coverage_complete"] is True
        assert ev["source_conflict"]["fixed_versions_by_source"]["osv"] == ["4.2.0"]
        assert ev["source_conflict"]["fixed_versions_by_source"]["ghsa"] == ["4.2.1"]
        assert ev["source_conflict"]["fixed_versions_by_source"]["cve_cna"] == ["4.2.1"]

        src_timestamps = {rec["source"]: rec["source_updated_at"] for rec in ev["source_records"]}
        assert src_timestamps["osv"].startswith("2026-11-04")
        assert src_timestamps["ghsa"].startswith("2026-10-20")
        assert src_timestamps["cve_cna"].startswith("2026-10-15")

        # Global incremental cursors MUST remain intact (never reset or overwritten by targeted fetches)
        db.expire_all()
        assert db.query(IntelligenceSourceState).filter(IntelligenceSourceState.source == "ghsa").first().source_cursor == frozen_ghsa_cursor
        assert db.query(IntelligenceSourceState).filter(IntelligenceSourceState.source == "nvd").first().source_cursor == frozen_nvd_cursor

        # 2. Repeated scan within TARGETED_REFRESH_TTL_SECONDS must NOT emit repeated GHSA/NVD/CVE CNA HTTP requests
        calls.clear()
        findings_2, prov_2 = enrich_scan_with_intelligence(db, [comp])
        assert len(findings_2) == 1
        assert findings_2[0]["evidence"]["fixed_versions"] == ["4.2.1"]
        assert prov_2["targeted_revalidation"]["identifiers_targeted"] == 0
        assert prov_2["targeted_revalidation"]["cache_hits"] >= 3
        targeted_http_urls = [
            c["url"]
            for c in calls
            if any(host in c["url"] for host in ("api.github.com", "services.nvd.nist.gov", "cveawg.mitre.org"))
        ]
        assert targeted_http_urls == []

        # 3. Remediation uses reconciled 4.2.1 cleanly
        rem = generate_remediation(findings, manifest_path="package.json", input_format="package_json")
        assert rem[0]["remediation"]["target_version"] == "4.2.1"
        assert rem[0]["remediation"]["source_coverage_complete"] is True
    finally:
        db.close()
        _reset_intelligence_tables()


def test_incomplete_source_coverage_vs_confirmed_no_conflict_and_stale_rejection(monkeypatch):
    """
    Missing authoritative sources must report INCOMPLETE_SOURCE_COVERAGE (never source_conflict=false),
    qualify deterministic remediation as partial coverage, and stale revisions never overwrite newer accepted ones.
    """
    from app.engine.intelligence.local import LocalProvider
    from app.engine.intelligence.sync_service import enrich_scan_with_intelligence
    from app.engine.remediation.remediation_engine import generate_remediation
    from app.schemas.components import CanonicalComponent

    _reset_intelligence_tables()
    monkeypatch.setattr(LocalProvider, "get_vulnerabilities", lambda self, ecosystem, name, version: [])
    monkeypatch.setattr(settings, "ENABLE_OSV", True)
    monkeypatch.setattr(settings, "ENABLE_GHSA", True)
    monkeypatch.setattr(settings, "ENABLE_NVD", True)
    monkeypatch.setattr(settings, "ENABLE_CVE_CNA", True)
    monkeypatch.setattr(settings, "GITHUB_TOKEN", "ghp-cov-test")
    monkeypatch.setattr(settings, "TARGETED_REFRESH_TTL_SECONDS", 900)

    db = db_base.SessionLocal()
    try:
        # Scenario 1: OSV succeeds, while GHSA returns 503 and CVE CNA / NVD time out -> INCOMPLETE_SOURCE_COVERAGE
        def partial_outage_handler(method, url, body, params, headers):
            if "api.osv.dev" in url and url.endswith("/querybatch"):
                return _resp(url, 200, {"results": [{"vulns": [{"id": "GHSA-7777-part-0001", "modified": "2026-09-01T00:00:00Z"}]}]})
            if "api.osv.dev" in url and "/vulns/GHSA-7777-part-0001" in url:
                return _resp(
                    url,
                    200,
                    {
                        "id": "GHSA-7777-part-0001",
                        "modified": "2026-09-01T00:00:00Z",
                        "aliases": ["CVE-2099-7701"],
                        "database_specific": {"severity": "HIGH"},
                        "affected": [{"package": {"ecosystem": "npm", "name": "acme-partial"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}]}],
                    },
                )
            if "api.github.com" in url:
                return _resp(url, 503, {"error": "ghsa unavailable"})
            raise httpx.ReadTimeout("upstream timeout")

        monkeypatch.setattr(httpx, "Client", _mock_http_router([], partial_outage_handler))
        comp = CanonicalComponent(name="acme-partial", version="1.5.0", ecosystem="npm", purl="pkg:npm/acme-partial@1.5.0", scope="runtime", is_direct=True)
        findings, prov = enrich_scan_with_intelligence(db, [comp])
        assert len(findings) == 1
        ev = findings[0]["evidence"]

        # OSV was recently validated, YET coverage is incomplete -> never claim NO_CONFLICT_CONFIRMED or FRESH
        assert ev["source_conflict"]["status"] == "INCOMPLETE_SOURCE_COVERAGE"
        assert ev["source_conflict"]["has_conflict"] is None
        assert ev["source_conflict"]["confirmed_no_conflict"] is False
        assert ev["source_coverage"]["coverage_complete"] is False
        assert set(ev["source_coverage"]["missing_sources"]) == {"ghsa", "nvd", "cve_cna"}
        assert ev["source_freshness"] == "PARTIAL_COVERAGE"
        assert prov["incomplete_coverage_count"] == 1
        assert any("incomplete" in u.lower() for u in ev["uncertainty"])

        rem = generate_remediation(findings, manifest_path="package.json", input_format="package_json")
        assert rem[0]["remediation"]["target_version"] == "2.0.0"
        assert rem[0]["remediation"]["source_coverage_complete"] is False
        assert "incomplete" in rem[0]["remediation"]["recommended_action"].lower()
        assert "to remediate all" not in rem[0]["remediation"]["recommended_action"].lower()

        # Scenario 2: All expected sources succeed and AGREE -> NO_CONFLICT_CONFIRMED + has_conflict=False
        _reset_intelligence_tables()
        monkeypatch.setattr(settings, "TARGETED_REFRESH_TTL_SECONDS", 900)

        def full_agreement_handler(method, url, body, params, headers):
            if "api.osv.dev" in url and url.endswith("/querybatch"):
                return _resp(url, 200, {"results": [{"vulns": [{"id": "GHSA-7777-full-0002", "modified": "2026-09-01T00:00:00Z"}]}]})
            if "api.osv.dev" in url and "/vulns/GHSA-7777-full-0002" in url:
                return _resp(
                    url,
                    200,
                    {
                        "id": "GHSA-7777-full-0002",
                        "modified": "2026-09-01T00:00:00Z",
                        "aliases": ["CVE-2099-7702"],
                        "database_specific": {"severity": "HIGH"},
                        "affected": [{"package": {"ecosystem": "npm", "name": "acme-agreed"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.5.0"}]}]}],
                    },
                )
            if "api.github.com/graphql" in url:
                return _resp(
                    url,
                    200,
                    {
                        "data": {
                            "securityAdvisory": {
                                "ghsaId": "GHSA-7777-full-0002",
                                "summary": "Agreed fix",
                                "severity": "HIGH",
                                "publishedAt": "2026-08-30T00:00:00Z",
                                "updatedAt": "2026-09-02T00:00:00Z",
                                "withdrawnAt": None,
                                "identifiers": [{"type": "CVE", "value": "CVE-2099-7702"}],
                                "references": [],
                                "vulnerabilities": {"nodes": [{"package": {"ecosystem": "NPM", "name": "acme-agreed"}, "vulnerableVersionRange": ">= 1.0.0, < 2.5.0", "firstPatchedVersion": {"identifier": "2.5.0"}}]},
                            }
                        }
                    },
                )
            if "services.nvd.nist.gov" in url:
                return _resp(url, 200, {"totalResults": 0, "vulnerabilities": []})
            if "cveawg.mitre.org" in url:
                return _resp(
                    url,
                    200,
                    {
                        "cveMetadata": {"cveId": "CVE-2099-7702", "state": "PUBLISHED", "dateUpdated": "2026-09-05T00:00:00Z"},
                        "containers": {
                            "cna": {
                                "providerMetadata": {"shortName": "SyntheticCNA"},
                                "descriptions": [{"lang": "en", "value": "Agreed CNA record"}],
                                "affected": [{"packageURL": "pkg:npm/acme-agreed", "defaultStatus": "unaffected", "versions": [{"version": "1.0.0", "lessThan": "2.5.0", "status": "affected", "versionType": "semver"}]}],
                            }
                        },
                    },
                )
            return _resp(url, 404, {})

        monkeypatch.setattr(httpx, "Client", _mock_http_router([], full_agreement_handler))
        comp_ok = CanonicalComponent(name="acme-agreed", version="1.5.0", ecosystem="npm", purl="pkg:npm/acme-agreed@1.5.0", scope="runtime", is_direct=True)
        findings_ok, _ = enrich_scan_with_intelligence(db, [comp_ok])
        assert len(findings_ok) == 1
        ev_ok = findings_ok[0]["evidence"]
        assert ev_ok["source_conflict"]["status"] == "NO_CONFLICT_CONFIRMED"
        assert ev_ok["source_conflict"]["has_conflict"] is False
        assert ev_ok["source_conflict"]["confirmed_no_conflict"] is True
        assert ev_ok["source_coverage"]["coverage_complete"] is True
        assert ev_ok["source_freshness"] == "FRESH"

        # Scenario 3: Stale CNA payload cannot overwrite newer accepted CNA revision
        res_stale = repo.upsert_normalized_advisories(
            db,
            [
                VulnerabilityRecord(
                    cve_id="CVE-2099-7702",
                    source_advisory_id="CVE-2099-7702",
                    ecosystem="npm",
                    package_name="acme-agreed",
                    severity="LOW",
                    fixed_versions=["1.9.9"],
                    source="cve_cna",
                    source_updated_at=datetime(2026, 8, 1, 0, 0, 0),
                )
            ],
        )
        assert res_stale["skipped_stale"] == 1
        stored_cna = (
            db.query(VulnerabilityAdvisory)
            .filter(VulnerabilityAdvisory.source == "cve_cna", VulnerabilityAdvisory.cve_id == "CVE-2099-7702")
            .first()
        )
        assert stored_cna.fixed_versions == ["2.5.0"]
    finally:
        db.close()
        _reset_intelligence_tables()


def test_per_source_coverage_states_live_cache_ttl_expired_timeout_rate_limit_and_no_match(monkeypatch):
    """Verify all 6 coverage & cache provenance states cleanly without confusing errors/stale caches with confirmed coverage."""
    from app.engine.intelligence.local import LocalProvider
    from app.engine.intelligence.sync_service import enrich_scan_with_intelligence
    from app.schemas.components import CanonicalComponent

    _reset_intelligence_tables()
    monkeypatch.setattr(LocalProvider, "get_vulnerabilities", lambda self, ecosystem, name, version: [])
    monkeypatch.setattr(settings, "ENABLE_OSV", True)
    monkeypatch.setattr(settings, "ENABLE_GHSA", True)
    monkeypatch.setattr(settings, "ENABLE_NVD", True)
    monkeypatch.setattr(settings, "ENABLE_CVE_CNA", True)
    monkeypatch.setattr(settings, "GITHUB_TOKEN", "ghp-state-audit-token")
    monkeypatch.setattr(settings, "TARGETED_REFRESH_TTL_SECONDS", 900)
    monkeypatch.setattr(settings, "TARGETED_REFRESH_ERROR_COOLDOWN_SECONDS", 60)

    db = db_base.SessionLocal()
    calls: List[Dict[str, Any]] = []
    mode_switch = {"phase": "live_ok"}

    def router_handler(method, url, body, params, headers):
        phase = mode_switch["phase"]
        if "api.osv.dev" in url and url.endswith("/querybatch"):
            return _resp(url, 200, {"results": [{"vulns": [{"id": "GHSA-5555-st81-0001", "modified": "2026-10-01T00:00:00Z"}]}]})
        if "api.osv.dev" in url and "/vulns/GHSA-5555-st81-0001" in url:
            return _resp(
                url,
                200,
                {
                    "id": "GHSA-5555-st81-0001",
                    "modified": "2026-10-01T00:00:00Z",
                    "aliases": ["CVE-2099-5501"],
                    "database_specific": {"severity": "HIGH"},
                    "affected": [{"package": {"ecosystem": "npm", "name": "acme-states"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}]}],
                },
            )
        if "api.github.com/graphql" in url:
            if phase == "timeout_after_expiry":
                raise httpx.ReadTimeout("GHSA simulated timeout after TTL expired")
            return _resp(
                url,
                200,
                {
                    "data": {
                        "securityAdvisory": {
                            "ghsaId": "GHSA-5555-st81-0001",
                            "summary": "Synthetic advisory",
                            "severity": "HIGH",
                            "publishedAt": "2026-09-20T00:00:00Z",
                            "updatedAt": "2026-10-01T00:00:00Z",
                            "withdrawnAt": None,
                            "identifiers": [{"type": "CVE", "value": "CVE-2099-5501"}],
                            "references": [],
                            "vulnerabilities": {"nodes": [{"package": {"ecosystem": "NPM", "name": "acme-states"}, "vulnerableVersionRange": ">= 1.0.0, < 2.0.0", "firstPatchedVersion": {"identifier": "2.0.0"}}]},
                        }
                    }
                },
            )
        if "services.nvd.nist.gov" in url:
            if phase == "timeout_after_expiry":
                return _resp(url, 403, {"message": "rate limit"}, headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(int(datetime.now(timezone.utc).timestamp()) + 600)})
            # Valid live lookup returning NO matching record
            return _resp(url, 200, {"totalResults": 0, "vulnerabilities": []})
        if "cveawg.mitre.org" in url:
            if phase == "timeout_after_expiry":
                raise httpx.ReadTimeout("CVE CNA timeout")
            return _resp(
                url,
                200,
                {
                    "cveMetadata": {"cveId": "CVE-2099-5501", "state": "PUBLISHED", "dateUpdated": "2026-10-02T00:00:00Z"},
                    "containers": {
                        "cna": {
                            "providerMetadata": {"shortName": "SyntheticCNA"},
                            "descriptions": [{"lang": "en", "value": "CNA agreed"}],
                            "affected": [{"packageURL": "pkg:npm/acme-states", "defaultStatus": "unaffected", "versions": [{"version": "1.0.0", "lessThan": "2.0.0", "status": "affected", "versionType": "semver"}]}],
                        }
                    },
                },
            )
        return _resp(url, 404, {})

    try:
        monkeypatch.setattr(httpx, "Client", _mock_http_router(calls, router_handler))
        comp = CanonicalComponent(name="acme-states", version="1.2.0", ecosystem="npm", purl="pkg:npm/acme-states@1.2.0", scope="runtime", is_direct=True)

        # Phase 1: Live provider responses (OSV, GHSA, CVE CNA found; NVD live 200 empty -> LIVE_NOT_FOUND)
        f1, _ = enrich_scan_with_intelligence(db, [comp])
        assert len(f1) == 1
        ev1 = f1[0]["evidence"]
        assert ev1["source_freshness"] == "FRESH"
        assert ev1["validation_status"] == "LIVE_VALIDATED"
        cov1 = ev1["source_coverage"]
        assert cov1["coverage_complete"] is True
        assert cov1["source_check_states"]["osv"] == "LIVE_FOUND"
        assert cov1["source_check_states"]["ghsa"] == "LIVE_FOUND"
        assert cov1["source_check_states"]["cve_cna"] == "LIVE_FOUND"
        assert cov1["source_check_states"]["nvd"] == "LIVE_NOT_FOUND"
        assert set(cov1["live_validated_sources"]) == {"osv", "ghsa", "cve_cna", "nvd"}
        assert cov1["cached_sources"] == []

        # Phase 2: Repeat scan within TTL -> uses cached GHSA/CNA/NVD cleanly AND distinguishes cache vs live
        calls.clear()
        f2, prov2 = enrich_scan_with_intelligence(db, [comp])
        ev2 = f2[0]["evidence"]
        cov2 = ev2["source_coverage"]
        assert prov2["targeted_revalidation"]["identifiers_targeted"] == 0
        assert cov2["coverage_complete"] is True
        assert ev2["source_freshness"] == "CACHED_WITHIN_TTL"
        assert ev2["validation_status"] == "PARTIAL_CACHE_WITHIN_TTL"
        assert cov2["source_check_states"]["ghsa"] == "CACHED_FOUND"
        assert cov2["source_check_states"]["cve_cna"] == "CACHED_FOUND"
        assert cov2["source_check_states"]["nvd"] == "CACHED_NOT_FOUND"
        assert set(cov2["cached_sources"]) == {"ghsa", "cve_cna", "nvd"}
        assert "osv" in cov2["live_validated_sources"]
        srec_by_src = {s["source"]: s for s in ev2["source_records"]}
        assert srec_by_src["ghsa"]["validation_mode"] == "cache"
        assert srec_by_src["ghsa"]["within_ttl"] is True

        # Phase 3: Expire TTL on cached advisories and targeted checks, then simulate timeout/rate-limit:
        # GHSA & CNA have EXPIRED cached advisories + timeout -> MUST report ERROR_STALE_CACHE & INCOMPLETE!
        # NVD had CACHED_NOT_FOUND now expired + HTTP 403 rate limit -> MUST report ERROR & INCOMPLETE!
        expired_ts = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=3)
        db.query(IntelligenceTargetedCheck).update({IntelligenceTargetedCheck.last_checked_at: expired_ts})
        db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.source.in_(["ghsa", "cve_cna"])).update(
            {VulnerabilityAdvisory.last_validated_at: expired_ts, VulnerabilityAdvisory.last_fetched_at: expired_ts}
        )
        db.commit()

        calls.clear()
        mode_switch["phase"] = "timeout_after_expiry"
        f3, _ = enrich_scan_with_intelligence(db, [comp])
        ev3 = f3[0]["evidence"]
        cov3 = ev3["source_coverage"]

        # Existing cached advisories MUST remain in DB (outage preservation), YET NEVER confirm coverage!
        assert db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.source == "ghsa", VulnerabilityAdvisory.cve_id == "CVE-2099-5501").count() == 1
        assert cov3["coverage_complete"] is False
        assert set(cov3["missing_sources"]) == {"ghsa", "nvd", "cve_cna"}
        assert cov3["checked_sources"] == ["osv"]
        assert cov3["source_check_states"]["ghsa"] == "ERROR_STALE_CACHE"
        assert cov3["source_check_states"]["cve_cna"] == "ERROR_STALE_CACHE"
        assert cov3["source_check_states"]["nvd"] == "ERROR"
        assert set(cov3["stale_cache_sources"]) == {"ghsa", "cve_cna"}
        assert ev3["source_conflict"]["status"] == "INCOMPLETE_SOURCE_COVERAGE"
        assert ev3["source_conflict"]["has_conflict"] is None
        assert ev3["source_freshness"] == "PARTIAL_COVERAGE"
        srec3_by_src = {s["source"]: s for s in ev3["source_records"]}
        assert srec3_by_src["ghsa"]["validation_mode"] == "stale_cache_on_error"
        assert srec3_by_src["ghsa"]["within_ttl"] is False

        # Phase 4: Follow-up scan inside error cooldown (60s) -> avoids spamming upstream while keeping ERROR/incomplete!
        calls.clear()
        f4, prov4 = enrich_scan_with_intelligence(db, [comp])
        assert prov4["targeted_revalidation"]["identifiers_targeted"] == 0
        cov4 = f4[0]["evidence"]["source_coverage"]
        assert cov4["coverage_complete"] is False
        assert set(cov4["missing_sources"]) == {"ghsa", "nvd", "cve_cna"}
        assert cov4["source_check_states"]["ghsa"] == "ERROR_STALE_CACHE"
        assert cov4["source_check_states"]["nvd"] == "ERROR"
    finally:
        db.close()
        _reset_intelligence_tables()


def test_ghsa_rest_fallback_rate_limit_schema_validation_and_timeout_budget(monkeypatch):
    """Verify GHSA REST fallback, schema validation, rate-limit short-circuiting, and bounded timeouts."""
    monkeypatch.setattr(settings, "ENABLE_GHSA", True)
    monkeypatch.setattr(settings, "GITHUB_TOKEN", None)  # Force public REST fallback
    calls: List[Dict[str, Any]] = []

    def handler(method, url, body, params, headers):
        if url.endswith("/GHSA-1111-rest-0001"):
            return _resp(
                url,
                200,
                {
                    "ghsa_id": "GHSA-1111-rest-0001",
                    "cve_id": "CVE-2099-1101",
                    "summary": "Valid REST advisory",
                    "severity": "high",
                    "published_at": "2026-08-01T00:00:00Z",
                    "updated_at": "2026-08-05T00:00:00Z",
                    "vulnerabilities": [
                        {
                            "package": {"ecosystem": "npm", "name": "acme-rest"},
                            "vulnerable_version_range": "< 1.5.0",
                            "first_patched_version": "1.5.0",
                        }
                    ],
                },
            )
        if url.endswith("/GHSA-2222-bad1-0002"):
            # HTTP 200 missing ghsa_id -> malformed schema MUST return ERROR, never NOT_FOUND!
            return _resp(url, 200, {"message": "unexpected proxy wrapper"})
        if url.endswith("/GHSA-3333-none-0003"):
            return _resp(url, 404, {"message": "Not Found"})
        if url.endswith("/GHSA-4444-rlim-0004") or url.endswith("/GHSA-5555-next-0005"):
            return _resp(
                url,
                403,
                {"message": "API rate limit exceeded"},
                headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(int(datetime.now(timezone.utc).timestamp()) + 3600)},
            )
        return _resp(url, 404, {})

    monkeypatch.setattr(httpx, "Client", _mock_http_router(calls, handler))
    prov = GHSAProvider(token="", timeout=1.5)

    recs_ok, found_ok, err_ok = prov.fetch_by_ghsa_id("GHSA-1111-REST-0001")
    assert found_ok is True and err_ok is None and len(recs_ok) == 1
    assert recs_ok[0].fixed_versions == ["1.5.0"]
    assert any(c["url"].endswith("/GHSA-1111-rest-0001") for c in calls)

    recs_bad, found_bad, err_bad = prov.fetch_by_ghsa_id("GHSA-2222-bad1-0002")
    assert found_bad is False and err_bad is not None and "Malformed" in err_bad and recs_bad == []

    recs_404, found_404, err_404 = prov.fetch_by_ghsa_id("GHSA-3333-none-0003")
    assert found_404 is False and err_404 is None and recs_404 == []

    # Rate limit short-circuit in query_targeted stops excess sequential/queued calls cleanly
    calls.clear()
    targets = [{"ghsa_id": f"GHSA-4444-rlim-000{i}", "cve_id": None} for i in range(4, 12)]
    # Force sequential check behavior verification via small batch where item #1 hits HTTP 403 rate limit
    _, rl_status, rl_errs = prov.query_targeted(targets, timeout_budget=1.0)
    assert all(st == "ERROR" for st in rl_status.values())
    assert len(rl_errs) == len(targets)

    # Configured timeout cannot masquerade as NOT_FOUND/FOUND
    monkeypatch.setattr(httpx, "Client", _mock_http_router([], lambda *a: (_ for _ in ()).throw(httpx.ReadTimeout("timeout"))))
    _, t_status, t_errs = prov.query_targeted([{"ghsa_id": "GHSA-9999-time-0009", "cve_id": None}], timeout_budget=0.4)
    assert t_status["GHSA-9999-TIME-0009"] == "ERROR"
    assert "GHSA-9999-TIME-0009" in t_errs


def test_legacy_schema_upgrade_registers_cve_cna_and_concurrent_upserts(tmp_path):
    """Upgrading existing DB creates intelligence_targeted_checks, registers cve_cna cleanly, preserves data, and handles concurrent upserts."""
    from concurrent.futures import ThreadPoolExecutor
    from sqlalchemy.orm import sessionmaker

    legacy_db = tmp_path / "upgrade_check.db"
    eng = create_engine(f"sqlite:///{legacy_db.as_posix()}", connect_args={"check_same_thread": False, "timeout": 15})
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE organizations (id VARCHAR PRIMARY KEY, name VARCHAR NOT NULL, created_at DATETIME)"))
        conn.execute(text("CREATE TABLE users (id VARCHAR PRIMARY KEY, organization_id VARCHAR NOT NULL, username VARCHAR UNIQUE NOT NULL, name VARCHAR NOT NULL, role VARCHAR NOT NULL, password_hash TEXT NOT NULL, is_active BOOLEAN NOT NULL DEFAULT 1, created_at DATETIME, updated_at DATETIME, last_login_at DATETIME)"))
        conn.execute(text("CREATE TABLE projects (id VARCHAR PRIMARY KEY, organization_id VARCHAR NOT NULL, owner_id VARCHAR, name VARCHAR NOT NULL, repo_url VARCHAR, environment VARCHAR, criticality VARCHAR, created_at DATETIME, archived_at DATETIME)"))
        conn.execute(
            text(
                "CREATE TABLE intelligence_source_states ("
                "source VARCHAR PRIMARY KEY, enabled BOOLEAN NOT NULL DEFAULT 1, status VARCHAR NOT NULL DEFAULT 'STALE', "
                "sync_interval_seconds INTEGER NOT NULL DEFAULT 900, last_attempt_at DATETIME, last_success_at DATETIME, "
                "last_source_update_at DATETIME, source_cursor VARCHAR, next_scheduled_sync_at DATETIME, last_duration_ms FLOAT, "
                "records_fetched INTEGER DEFAULT 0, records_updated INTEGER DEFAULT 0, consecutive_failures INTEGER DEFAULT 0, "
                "last_error TEXT, catalog_version VARCHAR, lease_owner VARCHAR, lease_generation INTEGER NOT NULL DEFAULT 0, "
                "lease_expires_at DATETIME, worker_heartbeat_at DATETIME, updated_at DATETIME)"
            )
        )
        conn.execute(text("INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization')"))
        conn.execute(text("INSERT INTO projects (id, organization_id, name) VALUES ('prj_keep', 'org_default', 'PreservedProject')"))
        conn.execute(
            text(
                "INSERT INTO intelligence_source_states (source, enabled, status, sync_interval_seconds, source_cursor) "
                "VALUES ('ghsa', 1, 'FRESH', 900, '2026-12-01T00:00:00Z')"
            )
        )

    try:
        db_base.init_db(eng)
        insp = inspect(eng)
        assert "intelligence_targeted_checks" in set(insp.get_table_names())
        uqs = [u["column_names"] for u in insp.get_unique_constraints("intelligence_targeted_checks")]
        assert ["source", "identifier"] in uqs

        LocalSess = sessionmaker(autocommit=False, autoflush=False, bind=eng)
        vdb = LocalSess()
        try:
            # cve_cna registered cleanly while ghsa cursor & existing project preserved
            sources = {s.source: s for s in vdb.query(IntelligenceSourceState).all()}
            assert {"osv", "ghsa", "nvd", "cisa_kev", "cve_cna"} <= set(sources.keys())
            assert sources["ghsa"].source_cursor == "2026-12-01T00:00:00Z"
            assert vdb.execute(text("SELECT name FROM projects WHERE id='prj_keep'")).scalar() == "PreservedProject"
        finally:
            vdb.close()

        # Concurrent upserts across threads on intelligence_targeted_checks & vulnerability_advisories
        barrier = threading.Barrier(6)

        def concurrent_worker(idx: int) -> None:
            wdb = LocalSess()
            try:
                barrier.wait(timeout=5.0)
                repo.ensure_intelligence_source_states(wdb)
                repo.record_targeted_check_results(
                    wdb,
                    [
                        {
                            "source": "ghsa",
                            "identifier": "GHSA-CONC-TEST-0001",
                            "check_status": "FOUND",
                            "source_updated_at": datetime(2026, 10, 15, 0, 0, 0),
                        }
                    ],
                )
                repo.upsert_normalized_advisories(
                    wdb,
                    [
                        VulnerabilityRecord(
                            cve_id="CVE-2099-9901",
                            source_advisory_id="CVE-2099-9901",
                            ecosystem="npm",
                            package_name="acme-conc",
                            severity="HIGH",
                            fixed_versions=[f"1.0.{idx}"],
                            source="cve_cna",
                            source_updated_at=datetime(2026, 10, 10 + idx, 0, 0, 0),
                        )
                    ],
                )
            finally:
                wdb.close()

        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(concurrent_worker, range(6)))

        chk_db = LocalSess()
        try:
            assert chk_db.query(IntelligenceTargetedCheck).filter(
                IntelligenceTargetedCheck.source == "ghsa",
                IntelligenceTargetedCheck.identifier == "GHSA-CONC-TEST-0001",
            ).count() == 1
            adv_rows = chk_db.query(VulnerabilityAdvisory).filter(
                VulnerabilityAdvisory.source == "cve_cna",
                VulnerabilityAdvisory.cve_id == "CVE-2099-9901",
            ).all()
            assert len(adv_rows) == 1
            assert adv_rows[0].fixed_versions == ["1.0.5"]
        finally:
            chk_db.close()
    finally:
        eng.dispose()


def test_prestart_init_schema_idempotent_upgrade_and_worker_skip(tmp_path, monkeypatch):
    """Pre-start schema init runs safely once before multi-worker boot, is idempotent, and skips worker init_db when flag set."""
    import asyncio
    import main as app_main
    from app.db.init_schema import run_prestart_initialization

    pre_db = tmp_path / "prestart_upgrade.db"
    eng = create_engine(f"sqlite:///{pre_db.as_posix()}", connect_args={"check_same_thread": False})
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE organizations (id VARCHAR PRIMARY KEY, name VARCHAR NOT NULL, created_at DATETIME)"))
        conn.execute(text("CREATE TABLE users (id VARCHAR PRIMARY KEY, organization_id VARCHAR NOT NULL, username VARCHAR UNIQUE NOT NULL, name VARCHAR NOT NULL, role VARCHAR NOT NULL, password_hash TEXT NOT NULL, is_active BOOLEAN NOT NULL DEFAULT 1, created_at DATETIME, updated_at DATETIME, last_login_at DATETIME)"))
        conn.execute(text("CREATE TABLE projects (id VARCHAR PRIMARY KEY, organization_id VARCHAR NOT NULL, owner_id VARCHAR, name VARCHAR NOT NULL, repo_url VARCHAR, environment VARCHAR, criticality VARCHAR, created_at DATETIME, archived_at DATETIME)"))
        conn.execute(
            text(
                "CREATE TABLE intelligence_source_states ("
                "source VARCHAR PRIMARY KEY, enabled BOOLEAN NOT NULL DEFAULT 1, status VARCHAR NOT NULL DEFAULT 'STALE', "
                "sync_interval_seconds INTEGER NOT NULL DEFAULT 900, last_attempt_at DATETIME, last_success_at DATETIME, "
                "last_source_update_at DATETIME, source_cursor VARCHAR, next_scheduled_sync_at DATETIME, last_duration_ms FLOAT, "
                "records_fetched INTEGER DEFAULT 0, records_updated INTEGER DEFAULT 0, consecutive_failures INTEGER DEFAULT 0, "
                "last_error TEXT, catalog_version VARCHAR, lease_owner VARCHAR, lease_generation INTEGER NOT NULL DEFAULT 0, "
                "lease_expires_at DATETIME, worker_heartbeat_at DATETIME, updated_at DATETIME)"
            )
        )
        conn.execute(text("INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization')"))
        conn.execute(text("INSERT INTO projects (id, organization_id, name) VALUES ('prj_existing', 'org_default', 'ExistingProdLike')"))
        conn.execute(text("INSERT INTO intelligence_source_states (source, enabled, status, sync_interval_seconds, source_cursor) VALUES ('nvd', 1, 'FRESH', 1800, '2026-12-10T00:00:00Z')"))

    try:
        res1 = run_prestart_initialization(target_engine=eng)
        res2 = run_prestart_initialization(target_engine=eng)
        assert res1["dialect"] == "sqlite"
        assert {"cisa_kev", "cve_cna", "ghsa", "nvd", "osv"} <= set(res2["registered_sources"])

        insp = inspect(eng)
        assert "intelligence_targeted_checks" in set(insp.get_table_names())
        with eng.connect() as conn:
            assert conn.execute(text("SELECT name FROM projects WHERE id='prj_existing'")).scalar() == "ExistingProdLike"
            assert conn.execute(text("SELECT source_cursor FROM intelligence_source_states WHERE source='nvd'")).scalar() == "2026-12-10T00:00:00Z"

        # Verify FastAPI lifespan skips concurrent worker DDL when SCS_SKIP_STARTUP_INIT_DB=1
        init_calls = []
        monkeypatch.setattr(app_main, "init_db", lambda *a, **kw: init_calls.append(1))
        monkeypatch.setattr(settings, "SKIP_STARTUP_INIT_DB", True)
        monkeypatch.setattr(settings, "ENABLE_BACKGROUND_WORKER", False)

        async def _enter_lifespan():
            async with app_main.lifespan(app_main.app):
                pass

        asyncio.run(_enter_lifespan())
        assert init_calls == []

        # Verify server-side DEFAULT 0 + NOT NULL enforcement on fresh schema's intelligence_source_states.lease_generation
        fresh_db = tmp_path / "fresh_default_notnull.db"
        f_eng = create_engine(f"sqlite:///{fresh_db.as_posix()}", connect_args={"check_same_thread": False})
        try:
            db_base.init_db(f_eng)
            f_insp = inspect(f_eng)
            cols = {c["name"]: c for c in f_insp.get_columns("intelligence_source_states")}
            assert cols["lease_generation"]["nullable"] is False
            assert cols["lease_generation"].get("default") is not None
            with f_eng.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO intelligence_source_states (source, enabled, status, sync_interval_seconds) "
                        "VALUES ('tmp_sqlite_def', 1, 'STALE', 900)"
                    )
                )
                assert conn.execute(
                    text("SELECT lease_generation FROM intelligence_source_states WHERE source = 'tmp_sqlite_def'")
                ).scalar() == 0
                conn.execute(text("DELETE FROM intelligence_source_states WHERE source = 'tmp_sqlite_def'"))
            from sqlalchemy.exc import IntegrityError as _IntErr
            with pytest.raises(_IntErr):
                with f_eng.begin() as conn:
                    conn.execute(
                        text(
                            "INSERT INTO intelligence_source_states "
                            "(source, enabled, status, sync_interval_seconds, lease_generation) "
                            "VALUES ('tmp_sqlite_null', 1, 'STALE', 900, NULL)"
                        )
                    )
        finally:
            f_eng.dispose()
    finally:
        eng.dispose()




