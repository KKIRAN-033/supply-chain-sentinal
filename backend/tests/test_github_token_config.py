"""Regression tests for consistent central settings.GITHUB_TOKEN usage (SCS_GITHUB_TOKEN)."""
import hashlib
import hmac
import json
import logging
import os
import sys
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from main import app  # noqa: E402
from app.core.config import Settings, settings  # noqa: E402
from app.core.rate_limiter import limiter  # noqa: E402
from app.engine.intelligence.ghsa import GHSAProvider  # noqa: E402


@pytest.fixture(autouse=True)
def reset_limiter():
    limiter.reset()
    yield
    limiter.reset()


@pytest.fixture
def client():
    return TestClient(app)


def test_settings_github_token_scs_prefix_precedence_and_legacy_compat(tmp_path, monkeypatch):
    """Settings loads SCS_GITHUB_TOKEN natively, prioritizes it over legacy vars, and preserves fallback compat."""
    monkeypatch.delenv("SCS_GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    empty_env = tmp_path / "empty.env"
    empty_env.write_text("", encoding="utf-8")

    # 1. Missing token -> None
    s_none = Settings(_env_file=str(empty_env))
    assert s_none.GITHUB_TOKEN is None

    # 2. SCS_GITHUB_TOKEN from .env -> loaded into settings.GITHUB_TOKEN (overrides legacy GITHUB_TOKEN/GH_TOKEN)
    monkeypatch.setenv("GITHUB_TOKEN", "legacy-unprefixed-token")
    monkeypatch.setenv("GH_TOKEN", "legacy-gh-token")
    env_with_scs = tmp_path / "scs.env"
    env_with_scs.write_text("SCS_GITHUB_TOKEN=ghp_scs_authoritative_123\n", encoding="utf-8")
    s_scs = Settings(_env_file=str(env_with_scs))
    assert s_scs.GITHUB_TOKEN == "ghp_scs_authoritative_123"

    # 3. Explicit blank SCS_GITHUB_TOKEN= disables token rather than inheriting ambient legacy env
    env_explicit_empty = tmp_path / "blank.env"
    env_explicit_empty.write_text("SCS_GITHUB_TOKEN=\n", encoding="utf-8")
    s_blank = Settings(_env_file=str(env_explicit_empty))
    assert s_blank.GITHUB_TOKEN is None

    # 4. When SCS_GITHUB_TOKEN is completely absent, legacy GH_TOKEN / GITHUB_TOKEN fallback remains compatible
    s_legacy = Settings(_env_file=str(empty_env))
    assert s_legacy.GITHUB_TOKEN == "legacy-unprefixed-token"

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    s_gh_only = Settings(_env_file=str(empty_env))
    assert s_gh_only.GITHUB_TOKEN == "legacy-gh-token"


def test_projects_private_repo_uses_central_settings_token_exclusively(client, admin_headers, monkeypatch):
    """Project manifest discovery/content endpoints use settings.GITHUB_TOKEN and ignore raw os.environ tokens."""
    central_tok = "ghp_central_settings_private_token_111"
    monkeypatch.setattr(settings, "GITHUB_TOKEN", central_tok)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_stale_raw_env_must_not_be_used")
    monkeypatch.setenv("GH_TOKEN", "ghp_stale_gh_env_must_not_be_used")
    monkeypatch.setenv("SCS_GITHUB_TOKEN", "ghp_raw_env_should_not_bypass_settings")

    slug = f"private-repo-{uuid.uuid4().hex[:8]}"
    repo_url = f"https://github.com/acme/{slug}"
    proj = client.post(
        "/api/v1/projects",
        json={"name": f"Priv {slug}", "repo_url": repo_url},
        headers=admin_headers,
    ).json()

    pkg_json = json.dumps({"name": slug, "version": "1.0.0", "dependencies": {"express": "4.19.2"}})
    observed_auth_headers: list[tuple[str, str]] = []

    def _mock_private_github(*args, **kwargs):
        class _Client:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, headers=None, params=None, **kw):
                auth = (headers or {}).get("Authorization", "")
                observed_auth_headers.append((url, auth))
                if auth != f"Bearer {central_tok}":
                    return httpx.Response(404, json={"message": "Not Found"}, request=httpx.Request("GET", url))

                if url.endswith(f"/repos/acme/{slug}"):
                    return httpx.Response(200, json={"default_branch": "main"}, request=httpx.Request("GET", url))
                if f"/repos/acme/{slug}/git/trees/main" in url:
                    return httpx.Response(
                        200,
                        json={"tree": [{"type": "blob", "path": "package.json"}]},
                        request=httpx.Request("GET", url),
                    )
                if f"/{slug}/main/package.json" in url or f"/repos/acme/{slug}/contents/package.json" in url:
                    return httpx.Response(200, text=pkg_json, request=httpx.Request("GET", url))
                return httpx.Response(404, json={}, request=httpx.Request("GET", url))

        return _Client()

    monkeypatch.setattr(httpx, "Client", _mock_private_github)

    res_list_url = client.get(f"/api/v1/projects/manifests-from-url?repo_url={repo_url}", headers=admin_headers)
    assert res_list_url.status_code == 200
    assert [m["path"] for m in res_list_url.json()["manifests"]] == ["package.json"]
    assert central_tok not in res_list_url.text

    res_content_url = client.get(
        f"/api/v1/projects/manifest-content-from-url?repo_url={repo_url}&path=package.json",
        headers=admin_headers,
    )
    assert res_content_url.status_code == 200
    assert json.loads(res_content_url.json()["content"])["name"] == slug
    assert central_tok not in res_content_url.text

    res_proj_list = client.get(f"/api/v1/projects/{proj['id']}/manifests", headers=admin_headers)
    assert res_proj_list.status_code == 200
    assert [m["path"] for m in res_proj_list.json()["manifests"]] == ["package.json"]

    res_proj_content = client.get(
        f"/api/v1/projects/{proj['id']}/manifest-content?path=package.json",
        headers=admin_headers,
    )
    assert res_proj_content.status_code == 200
    assert json.loads(res_proj_content.json()["content"])["name"] == slug

    assert len(observed_auth_headers) >= 4
    assert all(auth == f"Bearer {central_tok}" for _, auth in observed_auth_headers)


def test_public_repository_manifest_fetching_and_webhook_work_without_token(client, admin_headers, monkeypatch):
    """Public repository endpoints and webhooks omit Authorization header when settings.GITHUB_TOKEN is None."""
    monkeypatch.setattr(settings, "GITHUB_TOKEN", None)
    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsec_public_repo_test")
    monkeypatch.setattr(settings, "ENABLE_OSV", False)
    monkeypatch.setattr(settings, "ENABLE_NVD", False)
    monkeypatch.setattr(settings, "ENABLE_GHSA", False)
    monkeypatch.setattr(settings, "ENABLE_CVE_CNA", False)
    monkeypatch.setenv("GITHUB_TOKEN", "should-be-ignored-when-settings-is-none")
    monkeypatch.setenv("GH_TOKEN", "should-be-ignored-when-settings-is-none")

    slug = f"public-repo-{uuid.uuid4().hex[:8]}"
    repo_url = f"https://github.com/public-org/{slug}"
    proj = client.post(
        "/api/v1/projects",
        json={"name": f"Pub {slug}", "repo_url": repo_url},
        headers=admin_headers,
    ).json()

    pkg_json = json.dumps({"name": slug, "version": "1.0.0", "dependencies": {"express": "4.19.2"}})
    seen_headers: list[dict] = []

    def _mock_public_github(*args, **kwargs):
        class _Client:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, headers=None, params=None, **kw):
                hdrs = dict(headers or {})
                seen_headers.append(hdrs)
                assert "Authorization" not in hdrs
                if url.endswith(f"/repos/public-org/{slug}"):
                    return httpx.Response(200, json={"default_branch": "main"}, request=httpx.Request("GET", url))
                if "/git/trees/" in url:
                    return httpx.Response(
                        200,
                        json={"tree": [{"type": "blob", "path": "package.json"}]},
                        request=httpx.Request("GET", url),
                    )
                if "package.json" in url:
                    return httpx.Response(200, text=pkg_json, request=httpx.Request("GET", url))
                return httpx.Response(404, json={}, request=httpx.Request("GET", url))

        return _Client()

    monkeypatch.setattr(httpx, "Client", _mock_public_github)

    res_list = client.get(f"/api/v1/projects/{proj['id']}/manifests", headers=admin_headers)
    assert res_list.status_code == 200
    assert res_list.json()["manifests"][0]["path"] == "package.json"

    res_content = client.get(f"/api/v1/projects/{proj['id']}/manifest-content?path=package.json", headers=admin_headers)
    assert res_content.status_code == 200
    assert json.loads(res_content.json()["content"])["name"] == slug

    wh_body = json.dumps(
        {
            "after": "abcdef1234567890abcdef1234567890abcdef12",
            "ref": "refs/heads/main",
            "repository": {"html_url": repo_url},
        }
    ).encode("utf-8")
    sig = "sha256=" + hmac.new(b"whsec_public_repo_test", wh_body, hashlib.sha256).hexdigest()
    res_wh = client.post(
        "/api/v1/webhooks/github",
        content=wh_body,
        headers={"X-Hub-Signature-256": sig, "Content-Type": "application/json"},
    )
    assert res_wh.status_code == 202
    assert seen_headers


def test_invalid_github_token_never_leaks_and_distinguishes_auth_failure_from_not_found(
    client, admin_headers, monkeypatch, caplog
):
    """Invalid SCS_GITHUB_TOKEN returns 502 auth error on private access without exposing or logging token."""
    bad_tok = "ghp_invalid_secret_value_must_not_leak_777"
    monkeypatch.setattr(settings, "GITHUB_TOKEN", bad_tok)
    monkeypatch.setattr(settings, "WEBHOOK_SECRET", "whsec_invalid_tok_test")

    slug = f"priv-bad-tok-{uuid.uuid4().hex[:8]}"
    repo_url = f"https://github.com/acme/{slug}"
    proj = client.post(
        "/api/v1/projects",
        json={"name": f"BadTok {slug}", "repo_url": repo_url},
        headers=admin_headers,
    ).json()

    mode = {"status": 401}

    def _mock_auth_or_404(*args, **kwargs):
        class _Client:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, headers=None, params=None, **kw):
                if mode["status"] == 404:
                    return httpx.Response(404, json={"message": "Not Found"}, request=httpx.Request("GET", url))
                return httpx.Response(
                    401,
                    json={"message": f"Bad credentials for {bad_tok}"},
                    request=httpx.Request("GET", url),
                )

        return _Client()

    monkeypatch.setattr(httpx, "Client", _mock_auth_or_404)

    with caplog.at_level(logging.DEBUG):
        res_url_list = client.get(f"/api/v1/projects/manifests-from-url?repo_url={repo_url}", headers=admin_headers)
        assert res_url_list.status_code == 502
        assert res_url_list.json()["detail"]["code"] == "MANIFEST_FETCH_FAILED"
        assert bad_tok not in res_url_list.text

        res_proj_list = client.get(f"/api/v1/projects/{proj['id']}/manifests", headers=admin_headers)
        assert res_proj_list.status_code == 502
        assert bad_tok not in res_proj_list.text

        res_content = client.get(
            f"/api/v1/projects/manifest-content-from-url?repo_url={repo_url}&path=package.json",
            headers=admin_headers,
        )
        assert res_content.status_code == 502
        assert bad_tok not in res_content.text

        # Genuine missing file (404) returns 404 on interactive content lookup
        mode["status"] = 404
        res_missing = client.get(
            f"/api/v1/projects/manifest-content-from-url?repo_url={repo_url}&path=package.json",
            headers=admin_headers,
        )
        assert res_missing.status_code == 404

    assert bad_tok not in caplog.text


def test_ghsa_provider_uses_settings_token_syncs_and_scrubs_invalid_token_errors(monkeypatch, caplog):
    """GHSAProvider consumes settings.GITHUB_TOKEN, fetches GraphQL advisories, handles missing/invalid token safely."""
    ghsa_tok = "ghp_ghsa_secret_token_456"
    monkeypatch.setattr(settings, "ENABLE_GHSA", True)
    monkeypatch.setattr(settings, "GITHUB_TOKEN", ghsa_tok)

    mode = {"case": "valid"}

    def _mock_ghsa_http(*args, **kwargs):
        class _Client:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def post(self, url, json=None, params=None, headers=None, **kw):
                if mode["case"] == "invalid_401":
                    return httpx.Response(401, json={"message": "Bad credentials"}, request=httpx.Request("POST", url))
                if mode["case"] == "echo_err":
                    return httpx.Response(
                        200,
                        json={"errors": [{"type": "FORBIDDEN", "message": f"Invalid token {ghsa_tok}"}]},
                        request=httpx.Request("POST", url),
                    )
                assert headers["Authorization"] == f"Bearer {ghsa_tok}"
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "securityAdvisories": {
                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                                "nodes": [
                                    {
                                        "ghsaId": "GHSA-9999-8888-7777",
                                        "summary": "Demo advisory",
                                        "severity": "HIGH",
                                        "publishedAt": "2026-09-01T00:00:00Z",
                                        "updatedAt": "2026-09-02T00:00:00Z",
                                        "withdrawnAt": None,
                                        "identifiers": [{"type": "CVE", "value": "CVE-2026-99999"}],
                                        "references": [],
                                        "vulnerabilities": {
                                            "nodes": [
                                                {
                                                    "package": {"ecosystem": "NPM", "name": "express"},
                                                    "vulnerableVersionRange": "< 4.20.0",
                                                    "firstPatchedVersion": {"identifier": "4.20.0"},
                                                }
                                            ]
                                        },
                                    }
                                ],
                            }
                        }
                    },
                    request=httpx.Request("POST", url),
                )

            def get(self, url, params=None, headers=None, **kw):
                return httpx.Response(404, json={}, request=httpx.Request("GET", url))

        return _Client()

    monkeypatch.setattr(httpx, "Client", _mock_ghsa_http)

    with caplog.at_level(logging.DEBUG):
        prov = GHSAProvider()
        assert prov.token == ghsa_tok
        recs, meta, err = prov.sync_advisories()
        assert err is None
        assert len(recs) == 1
        assert recs[0].cve_id == "CVE-2026-99999"

        mode["case"] = "invalid_401"
        recs_401, _, err_401 = prov.sync_advisories()
        assert recs_401 == []
        assert err_401 is not None and "401" in err_401
        assert ghsa_tok not in err_401

        mode["case"] = "echo_err"
        recs_echo, found_echo, err_echo = prov.fetch_by_ghsa_id("GHSA-9999-8888-7777")
        assert recs_echo == [] and found_echo is False
        assert err_echo is not None and ghsa_tok not in err_echo

    assert ghsa_tok not in caplog.text

    # Missing token degrades safely on GraphQL sync without crashing
    monkeypatch.setattr(settings, "GITHUB_TOKEN", None)
    prov_no_tok = GHSAProvider()
    assert prov_no_tok.token is None
    recs_none, _, err_none = prov_no_tok.sync_advisories()
    assert recs_none == []
    assert err_none is not None and "SCS_GITHUB_TOKEN" in err_none
