"""Regression tests for GitHub webhook correctness, fail-closed manifest handling, and org isolation."""
import hashlib
import hmac
import json
import logging
import os
import sys
import uuid

import httpx
import pytest
from fastapi import BackgroundTasks
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from main import app  # noqa: E402
from app.api.v1 import webhooks as webhooks_mod  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.rate_limiter import limiter  # noqa: E402
from app.db import base as db_base  # noqa: E402
from app.db import repositories as repo  # noqa: E402
from app.db.models import AuditLog, Project, Scan, ScanJob  # noqa: E402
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


def _sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _create_project(client, headers, name: str, repo_url: str) -> str:
    res = client.post(
        "/api/v1/projects",
        json={"name": name, "repo_url": repo_url, "environment": "production", "criticality": "high"},
        headers=headers,
    )
    assert res.status_code == 201
    return res.json()["id"]


def _count_project_scans_and_jobs(project_id: str) -> tuple[int, int]:
    db = db_base.SessionLocal()
    try:
        scans = db.query(Scan).filter(Scan.project_id == project_id).count()
        jobs = db.query(ScanJob).filter(ScanJob.project_id == project_id).count()
        return scans, jobs
    finally:
        db.close()


def _latest_rejection_audit(project_id: str) -> AuditLog | None:
    db = db_base.SessionLocal()
    try:
        return (
            db.query(AuditLog)
            .filter(
                AuditLog.resource_type == "project",
                AuditLog.resource_id == project_id,
                AuditLog.action == "webhook_scan_rejected",
            )
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .first()
        )
    finally:
        db.close()


def test_webhook_missing_supported_manifests_creates_no_scan_or_synthetic_sbom(client, admin_headers, monkeypatch):
    """Repo with no supported manifest returns 422 NO_SUPPORTED_MANIFEST and creates zero scans/jobs."""
    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsec_missing_manifest_test")
    slug = f"missing-repo-{uuid.uuid4().hex[:8]}"
    repo_url = f"https://github.com/acme/{slug}"
    proj_id = _create_project(client, admin_headers, f"Missing {slug}", repo_url)

    def _mock_http_no_manifest(*args, **kwargs):
        class _Client:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, headers=None, params=None, **kw):
                if "/git/trees/" in url:
                    return httpx.Response(
                        200,
                        json={
                            "tree": [
                                {"type": "blob", "path": "README.md"},
                                {"type": "blob", "path": "Cargo.toml"},
                                {"type": "blob", "path": "yarn.lock"},
                            ]
                        },
                        request=httpx.Request("GET", url),
                    )
                return httpx.Response(404, json={}, request=httpx.Request("GET", url))

            def head(self, url, **kw):
                return httpx.Response(404, request=httpx.Request("HEAD", url))

        return _Client()

    monkeypatch.setattr(httpx, "Client", _mock_http_no_manifest)

    body = json.dumps(
        {
            "after": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            "ref": "refs/heads/main",
            "repository": {"html_url": repo_url, "full_name": f"acme/{slug}"},
        }
    ).encode("utf-8")
    res = client.post(
        "/api/v1/webhooks/github",
        content=body,
        headers={"X-Hub-Signature-256": _sign(body, "whsec_missing_manifest_test"), "Content-Type": "application/json"},
    )
    assert res.status_code == 422
    assert res.json()["detail"]["code"] == "NO_SUPPORTED_MANIFEST"
    assert _count_project_scans_and_jobs(proj_id) == (0, 0)

    audit = _latest_rejection_audit(proj_id)
    assert audit is not None
    assert audit.details["reason_code"] == "NO_SUPPORTED_MANIFEST"
    assert audit.details["commit_sha"] == "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
    assert audit.details["discovered_files_count"] == 2  # Cargo.toml + yarn.lock unsupported


def test_webhook_upstream_fetch_failure_fails_closed_and_redacts_secrets(
    client, admin_headers, monkeypatch, caplog
):
    """GitHub 403/5xx/timeout returns 502 MANIFEST_FETCH_FAILED, creates zero scans, and never leaks secrets."""
    secret_tok = "ghp_ultra_secret_webhook_token_987654"
    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsec_fetch_fail_test")
    monkeypatch.setattr(settings, "GITHUB_TOKEN", secret_tok)
    monkeypatch.delenv("SCS_GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)

    slug = f"outage-repo-{uuid.uuid4().hex[:8]}"
    repo_url = f"https://github.com/acme/{slug}"
    proj_id = _create_project(client, admin_headers, f"Outage {slug}", repo_url)

    mode = {"case": "tree_403"}
    seen_auth_headers: list[str] = []

    def _mock_http_failure(*args, **kwargs):
        class _Client:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, headers=None, params=None, **kw):
                if headers and headers.get("Authorization"):
                    seen_auth_headers.append(headers["Authorization"])
                if mode["case"] == "tree_403":
                    return httpx.Response(403, json={"message": f"rate limit for {secret_tok}"}, request=httpx.Request("GET", url))
                if "/git/trees/" in url:
                    return httpx.Response(
                        200,
                        json={"tree": [{"type": "blob", "path": "package.json"}]},
                        request=httpx.Request("GET", url),
                    )
                raise httpx.ReadTimeout(f"Upstream timeout carrying Authorization Bearer {secret_tok}")

            def head(self, url, headers=None, **kw):
                return httpx.Response(403, request=httpx.Request("HEAD", url))

        return _Client()

    monkeypatch.setattr(httpx, "Client", _mock_http_failure)

    body = json.dumps(
        {
            "after": "deadbeef00001111222233334444555566667777",
            "ref": "refs/heads/main",
            "repository": {"html_url": repo_url},
        }
    ).encode("utf-8")
    headers = {"X-Hub-Signature-256": _sign(body, "whsec_fetch_fail_test"), "Content-Type": "application/json"}

    with caplog.at_level(logging.WARNING):
        res_tree_403 = client.post("/api/v1/webhooks/github", content=body, headers=headers)
        assert res_tree_403.status_code == 502
        assert res_tree_403.json()["detail"]["code"] == "MANIFEST_FETCH_FAILED"
        assert secret_tok not in res_tree_403.text
        assert f"Bearer {secret_tok}" in seen_auth_headers
        assert _count_project_scans_and_jobs(proj_id) == (0, 0)

        mode["case"] = "content_timeout"
        res_timeout = client.post("/api/v1/webhooks/github", content=body, headers=headers)
        assert res_timeout.status_code == 502
        assert res_timeout.json()["detail"]["code"] == "MANIFEST_FETCH_FAILED"
        assert secret_tok not in res_timeout.text
        assert _count_project_scans_and_jobs(proj_id) == (0, 0)

    assert secret_tok not in caplog.text
    audit = _latest_rejection_audit(proj_id)
    assert audit is not None
    assert audit.details["reason_code"] == "MANIFEST_FETCH_FAILED"
    assert secret_tok not in json.dumps(audit.details)


@pytest.mark.parametrize(
    "path,fmt,content,expected_code",
    [
        ("package.json", "package_json", "", "EMPTY_MANIFEST"),
        ("package.json", "package_json", "   \n\t ", "EMPTY_MANIFEST"),
        ("package.json", "package_json", "{}", "EMPTY_MANIFEST"),
        ("package.json", "package_json", "{invalid-json", "MALFORMED_MANIFEST"),
        ("package.json", "package_json", '{"unrelated_key": 123}', "MALFORMED_MANIFEST"),
        ("package.json", "package_json", '{"name": "bad", "dependencies": "not-an-object"}', "MALFORMED_MANIFEST"),
        ("package.json", "package_json", "requests==2.31.0\n", "MALFORMED_MANIFEST"),
        ("requirements.txt", "requirements_txt", "# comment only\n\n", "EMPTY_MANIFEST"),
        ("requirements.txt", "requirements_txt", "<<<not valid python dep syntax>>>", "MALFORMED_MANIFEST"),
        ("bom.json", "cyclonedx", '{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}', "EMPTY_MANIFEST"),
    ],
)
def test_webhook_empty_and_malformed_manifests_rejected_without_scan_job(
    client, admin_headers, monkeypatch, path, fmt, content, expected_code
):
    """Empty or malformed manifests return 422 and never create a scan or scan job."""
    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsec_malformed_test")
    slug = f"malformed-{uuid.uuid4().hex[:8]}"
    repo_url = f"https://github.com/acme/{slug}"
    proj_id = _create_project(client, admin_headers, f"Malformed {slug}", repo_url)

    expected_sha = "1111222233334444555566667777888899990000"

    def _mock_discover_malformed(url, ref=None, raise_on_error=False):
        assert ref == expected_sha and raise_on_error is True
        return [{"name": path, "path": path, "format": fmt, "download_url": ""}]

    def _mock_content_malformed(url, p, ref=None, raise_on_error=False):
        assert ref == expected_sha and raise_on_error is True
        return {"path": p, "format": fmt, "ref": ref, "content": content}

    monkeypatch.setattr("app.api.v1.webhooks._fetch_manifests_for_repo_url", _mock_discover_malformed)
    monkeypatch.setattr("app.api.v1.webhooks._fetch_manifest_content_for_repo_url", _mock_content_malformed)

    body = json.dumps(
        {
            "after": expected_sha,
            "ref": "refs/heads/main",
            "repository": {"html_url": repo_url},
        }
    ).encode("utf-8")
    res = client.post(
        "/api/v1/webhooks/github",
        content=body,
        headers={"X-Hub-Signature-256": _sign(body, "whsec_malformed_test"), "Content-Type": "application/json"},
    )
    assert res.status_code == 422
    assert res.json()["detail"]["code"] == expected_code
    assert _count_project_scans_and_jobs(proj_id) == (0, 0)

    audit = _latest_rejection_audit(proj_id)
    assert audit is not None
    assert audit.details["reason_code"] == expected_code
    assert audit.details["manifest_path"] == path


def test_webhook_valid_manifest_pins_exact_commit_and_uses_settings_github_token(client, admin_headers, monkeypatch):
    """Valid push webhook uses exact commit SHA (never default branch fallback) and SCS_GITHUB_TOKEN via settings."""
    token = "ghp_settings_token_consistent_123"
    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsec_valid_commit_test")
    monkeypatch.setattr(settings, "GITHUB_TOKEN", token)
    monkeypatch.setattr(settings, "ENABLE_OSV", False)
    monkeypatch.setattr(settings, "ENABLE_NVD", False)
    monkeypatch.setattr(settings, "ENABLE_GHSA", False)
    monkeypatch.setattr(settings, "ENABLE_CVE_CNA", False)
    monkeypatch.delenv("SCS_GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)

    slug = f"valid-repo-{uuid.uuid4().hex[:8]}"
    repo_url = f"https://github.com/acme/{slug}"
    proj_id = _create_project(client, admin_headers, f"Valid {slug}", repo_url)

    target_sha = "cafebabe1234567890abcdef1234567890abcdef"
    requested_urls: list[str] = []

    commit_pkg_json = json.dumps(
        {"name": slug, "version": "1.0.0", "dependencies": {"express": "4.18.2"}}
    )
    commit_lock_json = json.dumps(
        {
            "name": slug,
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": slug, "version": "1.0.0", "dependencies": {"express": "4.18.2"}},
                "node_modules/express": {"version": "4.18.2"},
            },
        }
    )

    def _mock_http_valid(*args, **kwargs):
        class _Client:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, headers=None, params=None, **kw):
                requested_urls.append(url)
                assert headers is not None and headers.get("Authorization") == f"Bearer {token}"
                # Ensure default branch is never queried when commit SHA is specified
                assert "/main/" not in url and "/trees/main" not in url

                if f"/git/trees/{target_sha}" in url:
                    return httpx.Response(
                        200,
                        json={
                            "tree": [
                                {"type": "blob", "path": "package.json"},
                                {"type": "blob", "path": "package-lock.json"},
                            ]
                        },
                        request=httpx.Request("GET", url),
                    )
                if f"/{target_sha}/package-lock.json" in url:
                    return httpx.Response(200, text=commit_lock_json, request=httpx.Request("GET", url))
                if f"/{target_sha}/package.json" in url:
                    return httpx.Response(200, text=commit_pkg_json, request=httpx.Request("GET", url))
                return httpx.Response(404, json={}, request=httpx.Request("GET", url))

        return _Client()

    monkeypatch.setattr(httpx, "Client", _mock_http_valid)

    body = json.dumps(
        {
            "after": target_sha,
            "ref": "refs/heads/feature-upgrade",
            "repository": {"html_url": repo_url, "full_name": f"acme/{slug}", "default_branch": "main"},
        }
    ).encode("utf-8")

    res = client.post(
        "/api/v1/webhooks/github",
        content=body,
        headers={"X-Hub-Signature-256": _sign(body, "whsec_valid_commit_test"), "Content-Type": "application/json"},
    )
    assert res.status_code == 202
    data = res.json()
    assert data["status"] == "ACCEPTED"
    assert data["manifest_path"] == "package-lock.json"
    assert data["input_format"] == "package_lock_json"
    assert data["commit"] == target_sha[:8]
    assert any(target_sha in u for u in requested_urls)

    scans_cnt, jobs_cnt = _count_project_scans_and_jobs(proj_id)
    assert scans_cnt == 1 and jobs_cnt == 1

    db = db_base.SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == data["scan_id"]).first()
        assert scan is not None
        assert scan.provenance["commit_sha"] == target_sha
        assert scan.provenance["manifest_path"] == "package-lock.json"
        job = db.query(ScanJob).filter(ScanJob.scan_id == scan.id).first()
        assert job is not None
        # Worker may or may not have purged raw_content yet depending on async thread, verify DB job was created
        assert job.project_id == proj_id
    finally:
        db.close()


def test_webhook_invalid_signature_and_secret_missing_fail_closed(client, admin_headers, monkeypatch):
    """Missing secret returns 503; missing/invalid HMAC returns 403 and touches no project/scan/audit state."""
    slug = f"sig-repo-{uuid.uuid4().hex[:8]}"
    repo_url = f"https://github.com/acme/{slug}"
    proj_id = _create_project(client, admin_headers, f"Sig {slug}", repo_url)

    body = json.dumps({"after": "deadbeef1234", "repository": {"html_url": repo_url}}).encode("utf-8")

    monkeypatch.setattr(settings, "WEBHOOK_SECRET", None)
    assert (
        client.post(
            "/api/v1/webhooks/github",
            content=body,
            headers={"X-Hub-Signature-256": "sha256=anything", "Content-Type": "application/json"},
        ).status_code
        == 503
    )

    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsec_real_secret_key")
    res_missing_sig = client.post(
        "/api/v1/webhooks/github",
        content=body,
        headers={"Content-Type": "application/json"},
    )
    assert res_missing_sig.status_code == 403
    assert res_missing_sig.json()["detail"]["code"] == "INVALID_SIGNATURE"

    res_wrong_sig = client.post(
        "/api/v1/webhooks/github",
        content=body,
        headers={"X-Hub-Signature-256": _sign(body, "wrong-secret"), "Content-Type": "application/json"},
    )
    assert res_wrong_sig.status_code == 403
    assert res_wrong_sig.json()["detail"]["code"] == "INVALID_SIGNATURE"
    assert _count_project_scans_and_jobs(proj_id) == (0, 0)
    assert _latest_rejection_audit(proj_id) is None


def test_webhook_repo_project_mismatch_org_isolation_and_commit_guards(client, admin_headers, monkeypatch):
    """Block repo/project mismatch, cross-org hijacking, ambiguous multi-org repos, and ref spoofing."""
    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsec_mismatch_iso_test")

    org_a_headers = create_user_and_headers(
        f"wh-a-{uuid.uuid4().hex[:6]}@test.local", role="admin", org_id=f"org_a_{uuid.uuid4().hex[:6]}", org_name="Org A"
    )
    org_b_id = f"org_b_{uuid.uuid4().hex[:6]}"
    org_b_headers = create_user_and_headers(
        f"wh-b-{uuid.uuid4().hex[:6]}@test.local", role="admin", org_id=org_b_id, org_name="Org B"
    )

    shared_repo = f"https://github.com/acme/shared-{uuid.uuid4().hex[:8]}"
    other_repo = f"https://github.com/evil/other-{uuid.uuid4().hex[:8]}"
    proj_a = _create_project(client, org_a_headers, "Org A Project", shared_repo)
    proj_b = _create_project(client, org_b_headers, "Org B Project", shared_repo)

    # 1. Explicit X-Sentinel-Project-Id with mismatched payload repository -> 409 REPOSITORY_PROJECT_MISMATCH
    mismatch_body = json.dumps(
        {
            "after": "feedface1234",
            "repository": {"html_url": other_repo, "full_name": "evil/other"},
        }
    ).encode("utf-8")
    res_mismatch = client.post(
        "/api/v1/webhooks/github",
        content=mismatch_body,
        headers={
            "X-Hub-Signature-256": _sign(mismatch_body, "whsec_mismatch_iso_test"),
            "X-Sentinel-Project-Id": proj_a,
            "Content-Type": "application/json",
        },
    )
    assert res_mismatch.status_code == 409
    assert res_mismatch.json()["detail"]["code"] == "REPOSITORY_PROJECT_MISMATCH"
    assert _count_project_scans_and_jobs(proj_a) == (0, 0)
    assert _latest_rejection_audit(proj_a).details["reason_code"] == "REPOSITORY_PROJECT_MISMATCH"

    # 2. Cross-org header X-Sentinel-Organization-Id targeting proj_a from org_b -> 403 FORBIDDEN
    matching_body = json.dumps(
        {"after": "deadbeef1234", "ref": "refs/heads/main", "repository": {"html_url": shared_repo}}
    ).encode("utf-8")
    res_cross_org = client.post(
        "/api/v1/webhooks/github",
        content=matching_body,
        headers={
            "X-Hub-Signature-256": _sign(matching_body, "whsec_mismatch_iso_test"),
            "X-Sentinel-Project-Id": proj_a,
            "X-Sentinel-Organization-Id": org_b_id,
            "Content-Type": "application/json",
        },
    )
    assert res_cross_org.status_code == 403
    assert _count_project_scans_and_jobs(proj_a) == (0, 0)

    # 3. Ambiguous multi-org repo URL without X-Sentinel-Project-Id / org scope -> 409 AMBIGUOUS_PROJECT
    res_ambig = client.post(
        "/api/v1/webhooks/github",
        content=matching_body,
        headers={"X-Hub-Signature-256": _sign(matching_body, "whsec_mismatch_iso_test"), "Content-Type": "application/json"},
    )
    assert res_ambig.status_code == 409
    assert res_ambig.json()["detail"]["code"] == "AMBIGUOUS_PROJECT"
    assert _count_project_scans_and_jobs(proj_a) == (0, 0)
    assert _count_project_scans_and_jobs(proj_b) == (0, 0)

    # 4. Spoofed fetcher returning a different branch/ref than webhook commit -> 502 MANIFEST_FETCH_FAILED
    def _mock_spoof_discover(url, ref=None, raise_on_error=False):
        assert ref == "deadbeef1234" and raise_on_error is True
        return [{"name": "package.json", "path": "package.json", "format": "package_json"}]

    def _mock_spoof_content(url, path, ref=None, raise_on_error=False):
        assert ref == "deadbeef1234" and raise_on_error is True
        return {
            "path": path,
            "format": "package_json",
            "ref": "wrong-branch-main",
            "content": json.dumps({"name": "demo", "dependencies": {"express": "4.19.2"}}),
        }

    monkeypatch.setattr("app.api.v1.webhooks._fetch_manifests_for_repo_url", _mock_spoof_discover)
    monkeypatch.setattr("app.api.v1.webhooks._fetch_manifest_content_for_repo_url", _mock_spoof_content)
    res_ref_spoof = client.post(
        "/api/v1/webhooks/github",
        content=matching_body,
        headers={
            "X-Hub-Signature-256": _sign(matching_body, "whsec_mismatch_iso_test"),
            "X-Sentinel-Project-Id": proj_b,
            "X-Sentinel-Organization-Id": org_b_id,
            "Content-Type": "application/json",
        },
    )
    assert res_ref_spoof.status_code == 502
    assert res_ref_spoof.json()["detail"]["code"] == "MANIFEST_FETCH_FAILED"
    assert _count_project_scans_and_jobs(proj_b) == (0, 0)

    # 5. Ping & deleted branch events are cleanly ignored without scans
    ping_body = json.dumps({"zen": "Design for failure."}).encode("utf-8")
    res_ping = client.post(
        "/api/v1/webhooks/github",
        content=ping_body,
        headers={
            "X-Hub-Signature-256": _sign(ping_body, "whsec_mismatch_iso_test"),
            "X-GitHub-Event": "ping",
            "Content-Type": "application/json",
        },
    )
    assert res_ping.status_code == 200
    assert res_ping.json()["status"] == "PONG"

    del_body = json.dumps(
        {"deleted": True, "after": "0" * 40, "repository": {"html_url": shared_repo}}
    ).encode("utf-8")
    res_del = client.post(
        "/api/v1/webhooks/github",
        content=del_body,
        headers={"X-Hub-Signature-256": _sign(del_body, "whsec_mismatch_iso_test"), "Content-Type": "application/json"},
    )
    assert res_del.status_code == 200
    assert res_del.json()["code"] == "BRANCH_DELETED"


def test_monitoring_trigger_repo_change_rejects_empty_or_malformed_manifest(client, admin_headers):
    """MonitoringService.trigger_repo_change never queues Scan/ScanJob when raw_content is empty or malformed."""
    slug = f"mon-guard-{uuid.uuid4().hex[:8]}"
    proj_id = _create_project(client, admin_headers, f"Mon {slug}", f"https://github.com/acme/{slug}")

    db = db_base.SessionLocal()
    try:
        bg = BackgroundTasks()
        with pytest.raises(ValueError):
            MonitoringService.trigger_repo_change(proj_id, "abc12345", "", bg, db, input_format="package_json")
        with pytest.raises(ValueError):
            MonitoringService.trigger_repo_change(proj_id, "abc12345", "{bad", bg, db, input_format="package_json")
        assert _count_project_scans_and_jobs(proj_id) == (0, 0)
    finally:
        db.close()


@pytest.mark.parametrize(
    "bad_ref_kwargs,expected_reason",
    [
        ({}, "MISSING_FETCHED_REF"),
        ({"ref": None}, "MISSING_FETCHED_REF"),
        ({"ref": ""}, "MISSING_FETCHED_REF"),
        ({"ref": "   "}, "MISSING_FETCHED_REF"),
        ({"ref": "wrong-branch-main"}, "COMMIT_REF_MISMATCH"),
    ],
)
def test_webhook_mandatory_fetched_ref_rejects_missing_empty_and_mismatched(
    client, admin_headers, monkeypatch, bad_ref_kwargs, expected_reason
):
    """Missing, empty, whitespace, or mismatched content_res['ref'] must be rejected with zero scans/jobs."""
    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsec_ref_mandatory_test")
    slug = f"ref-check-{uuid.uuid4().hex[:8]}"
    repo_url = f"https://github.com/acme/{slug}"
    proj_id = _create_project(client, admin_headers, f"RefCheck {slug}", repo_url)
    target_sha = "1234567890abcdef1234567890abcdef12345678"

    monkeypatch.setattr(
        "app.api.v1.webhooks._fetch_manifests_for_repo_url",
        lambda url, **kw: [{"name": "package.json", "path": "package.json", "format": "package_json"}],
    )
    monkeypatch.setattr(
        "app.api.v1.webhooks._fetch_manifest_content_for_repo_url",
        lambda url, path, **kw: {
            "path": path,
            "format": "package_json",
            "content": json.dumps({"name": "app", "dependencies": {"express": "4.19.2"}}),
            **bad_ref_kwargs,
        },
    )

    body = json.dumps(
        {
            "after": target_sha,
            "ref": "refs/heads/main",
            "repository": {"html_url": repo_url},
        }
    ).encode("utf-8")
    res = client.post(
        "/api/v1/webhooks/github",
        content=body,
        headers={"X-Hub-Signature-256": _sign(body, "whsec_ref_mandatory_test"), "Content-Type": "application/json"},
    )
    assert res.status_code == 502
    assert res.json()["detail"]["code"] == "MANIFEST_FETCH_FAILED"
    assert _count_project_scans_and_jobs(proj_id) == (0, 0)

    audit = _latest_rejection_audit(proj_id)
    assert audit is not None
    assert audit.details["reason_code"] == expected_reason
    assert audit.details["ref"] == target_sha


def test_webhook_exact_fetched_ref_accepted(client, admin_headers, monkeypatch):
    """Exact matching fetched ref succeeds (202 ACCEPTED) and enqueues exactly one Scan + ScanJob."""
    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsec_ref_exact_test")
    slug = f"ref-ok-{uuid.uuid4().hex[:8]}"
    repo_url = f"https://github.com/acme/{slug}"
    proj_id = _create_project(client, admin_headers, f"RefOk {slug}", repo_url)
    target_sha = "abcdef1234567890abcdef1234567890abcdef12"

    seen_calls: dict[str, list[dict]] = {"discover": [], "content": []}

    def _discover(url, ref=None, raise_on_error=False):
        seen_calls["discover"].append({"url": url, "ref": ref, "raise_on_error": raise_on_error})
        return [{"name": "package.json", "path": "package.json", "format": "package_json"}]

    def _content(url, path, ref=None, raise_on_error=False):
        seen_calls["content"].append({"url": url, "path": path, "ref": ref, "raise_on_error": raise_on_error})
        return {
            "path": path,
            "format": "package_json",
            "ref": f"  {target_sha}  ",
            "content": json.dumps({"name": "exact-ref-app", "dependencies": {"express": "4.19.2"}}),
        }

    monkeypatch.setattr("app.api.v1.webhooks._fetch_manifests_for_repo_url", _discover)
    monkeypatch.setattr("app.api.v1.webhooks._fetch_manifest_content_for_repo_url", _content)

    body = json.dumps(
        {
            "after": target_sha,
            "ref": "refs/heads/release",
            "repository": {"html_url": repo_url},
        }
    ).encode("utf-8")
    res = client.post(
        "/api/v1/webhooks/github",
        content=body,
        headers={"X-Hub-Signature-256": _sign(body, "whsec_ref_exact_test"), "Content-Type": "application/json"},
    )
    assert res.status_code == 202
    assert res.json()["status"] == "ACCEPTED"
    assert res.json()["commit"] == target_sha[:8]
    assert seen_calls["discover"] == [{"url": repo_url, "ref": target_sha, "raise_on_error": True}]
    assert seen_calls["content"] == [{"url": repo_url, "path": "package.json", "ref": target_sha, "raise_on_error": True}]
    assert _count_project_scans_and_jobs(proj_id) == (1, 1)


def test_webhook_internal_typeerror_not_retried_without_pinned_args_for_both_helpers(
    client, admin_headers, monkeypatch
):
    """Internal TypeError inside discovery or content fetcher propagates once; never retried dropping ref/raise_on_error."""
    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsec_typeerror_noretry_test")
    slug = f"typeerr-{uuid.uuid4().hex[:8]}"
    repo_url = f"https://github.com/acme/{slug}"
    proj_id = _create_project(client, admin_headers, f"TypeErr {slug}", repo_url)
    target_sha = "9999888877776666555544443333222211110000"

    # 1. Discovery helper raises internal TypeError -> called strictly once, never retried without kwargs
    discover_calls: list[dict] = []

    def _buggy_discover(url, ref=None, raise_on_error=False):
        discover_calls.append({"url": url, "ref": ref, "raise_on_error": raise_on_error})
        raise TypeError("internal discovery bug: unsupported operand")

    monkeypatch.setattr("app.api.v1.webhooks._fetch_manifests_for_repo_url", _buggy_discover)
    with pytest.raises(TypeError, match="internal discovery bug"):
        webhooks_mod._invoke_fetch_manifests(repo_url, target_sha)
    assert len(discover_calls) == 1
    assert discover_calls[0] == {"url": repo_url, "ref": target_sha, "raise_on_error": True}

    discover_calls.clear()
    body = json.dumps(
        {"after": target_sha, "ref": "refs/heads/main", "repository": {"html_url": repo_url}}
    ).encode("utf-8")
    res_disc = client.post(
        "/api/v1/webhooks/github",
        content=body,
        headers={"X-Hub-Signature-256": _sign(body, "whsec_typeerror_noretry_test"), "Content-Type": "application/json"},
    )
    assert res_disc.status_code == 502
    assert res_disc.json()["detail"]["code"] == "MANIFEST_FETCH_FAILED"
    assert len(discover_calls) == 1
    assert discover_calls[0]["ref"] == target_sha and discover_calls[0]["raise_on_error"] is True
    assert _count_project_scans_and_jobs(proj_id) == (0, 0)

    # 2. Content helper raises internal TypeError -> called strictly once, never retried without kwargs
    monkeypatch.setattr(
        "app.api.v1.webhooks._fetch_manifests_for_repo_url",
        lambda url, ref=None, raise_on_error=False: [{"name": "package.json", "path": "package.json", "format": "package_json"}],
    )
    content_calls: list[dict] = []

    def _buggy_content(url, path, ref=None, raise_on_error=False):
        content_calls.append({"url": url, "path": path, "ref": ref, "raise_on_error": raise_on_error})
        raise TypeError("internal content bug: invalid decode")

    monkeypatch.setattr("app.api.v1.webhooks._fetch_manifest_content_for_repo_url", _buggy_content)
    with pytest.raises(TypeError, match="internal content bug"):
        webhooks_mod._invoke_fetch_manifest_content(repo_url, "package.json", target_sha)
    assert len(content_calls) == 1
    assert content_calls[0] == {"url": repo_url, "path": "package.json", "ref": target_sha, "raise_on_error": True}

    content_calls.clear()
    res_cont = client.post(
        "/api/v1/webhooks/github",
        content=body,
        headers={"X-Hub-Signature-256": _sign(body, "whsec_typeerror_noretry_test"), "Content-Type": "application/json"},
    )
    assert res_cont.status_code == 502
    assert res_cont.json()["detail"]["code"] == "MANIFEST_FETCH_FAILED"
    assert len(content_calls) == 1
    assert content_calls[0]["ref"] == target_sha and content_calls[0]["raise_on_error"] is True
    assert _count_project_scans_and_jobs(proj_id) == (0, 0)
    assert _latest_rejection_audit(proj_id).details["reason_code"] == "MANIFEST_FETCH_FAILED"

def test_webhook_never_invokes_fetch_helpers_without_mandatory_ref_and_fail_closed_flags(
    client, admin_headers, monkeypatch
):
    """Fetch wrappers must always pass explicit ref and raise_on_error=True with zero positional-only fallback."""
    assert not hasattr(webhooks_mod, "_build_optional_fetch_kwargs")

    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsec_no_fallback_mandatory_test")
    slug = f"nofallback-{uuid.uuid4().hex[:8]}"
    repo_url = f"https://github.com/acme/{slug}"
    proj_id = _create_project(client, admin_headers, f"NoFallback {slug}", repo_url)
    target_sha = "deadc0de1234567890abcdef1234567890abcdef"
    body = json.dumps(
        {"after": target_sha, "ref": "refs/heads/main", "repository": {"html_url": repo_url}}
    ).encode("utf-8")
    sig_hdr = {"X-Hub-Signature-256": _sign(body, "whsec_no_fallback_mandatory_test"), "Content-Type": "application/json"}

    # Positional-only discovery helper missing ref/raise_on_error must fail immediately (never invoked without kwargs)
    positional_disc_hits: list[str] = []
    monkeypatch.setattr(
        "app.api.v1.webhooks._fetch_manifests_for_repo_url",
        lambda url: positional_disc_hits.append(url) or [],
    )
    with pytest.raises(TypeError):
        webhooks_mod._invoke_fetch_manifests(repo_url, target_sha)
    assert positional_disc_hits == []

    res_disc_fail = client.post("/api/v1/webhooks/github", content=body, headers=sig_hdr)
    assert res_disc_fail.status_code == 502
    assert res_disc_fail.json()["detail"]["code"] == "MANIFEST_FETCH_FAILED"
    assert positional_disc_hits == []
    assert _count_project_scans_and_jobs(proj_id) == (0, 0)

    # Positional-only content helper missing ref/raise_on_error must fail immediately (never invoked without kwargs)
    monkeypatch.setattr(
        "app.api.v1.webhooks._fetch_manifests_for_repo_url",
        lambda url, ref=None, raise_on_error=False: [{"name": "package.json", "path": "package.json", "format": "package_json"}],
    )
    positional_cont_hits: list[tuple[str, str]] = []
    monkeypatch.setattr(
        "app.api.v1.webhooks._fetch_manifest_content_for_repo_url",
        lambda url, path: positional_cont_hits.append((url, path)) or {"path": path, "ref": target_sha, "content": "{}"},
    )
    with pytest.raises(TypeError):
        webhooks_mod._invoke_fetch_manifest_content(repo_url, "package.json", target_sha)
    assert positional_cont_hits == []

    res_cont_fail = client.post("/api/v1/webhooks/github", content=body, headers=sig_hdr)
    assert res_cont_fail.status_code == 502
    assert res_cont_fail.json()["detail"]["code"] == "MANIFEST_FETCH_FAILED"
    assert positional_cont_hits == []
    assert _count_project_scans_and_jobs(proj_id) == (0, 0)
