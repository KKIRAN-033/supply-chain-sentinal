"""Regression test suite for Phase 2 Security Hardening, Durable Scans, Seed, and Risk Scoring."""
import gzip
import hashlib
import hmac
import inspect
import json
import os
import secrets
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from main import app
from app.api.v1 import auth as auth_module
from app.core.config import Settings, settings
from app.core.rate_limiter import limiter
from app.core.security import hash_password, hash_token, utc_now, verify_password
from app.db import base as db_base
from app.db import repositories as repo
from app.db.models import (
    ApiKey,
    AuditLog,
    BootstrapRecord,
    Component,
    Dependency,
    Finding,
    LoginAttempt,
    Organization,
    Policy,
    Project,
    RiskHistory,
    Scan,
    ScanJob,
    User,
    UserSession,
)
from app.db.seed import seed_database
from app.engine.policy.policy_engine import evaluate_policy
from app.engine.scoring.risk_engine import calculate_risk
from app.engine.worker import execute_scan_job
from tests.conftest import create_user_and_headers


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    limiter.reset()
    yield
    limiter.reset()


@pytest.fixture
def client():
    return TestClient(app)


# ==============================================================================
# 1. Zero Hardcoded Credentials & Argon2id Password Hashing
# ==============================================================================

def test_no_hardcoded_default_passwords_in_source():
    """Ensure legacy default credentials and SHA-256 password dicts are completely removed."""
    auth_src = inspect.getsource(auth_module)
    assert "Sentinel@2026!" not in auth_src
    assert "DEFAULT_USERS" not in auth_src

    login_tsx = (Path(__file__).resolve().parents[2] / "frontend" / "src" / "pages" / "LoginPage.tsx").read_text(encoding="utf-8")
    assert "Sentinel@2026!" not in login_tsx
    assert "admin@sentinel.sec" not in login_tsx
    assert "analyst@sentinel.sec" not in login_tsx


def test_argon2id_hashing_and_salting():
    """Verify passwords use Argon2id with unique per-hash salts."""
    pw = "StrongSupplyChainPass#2026"
    h1 = hash_password(pw)
    h2 = hash_password(pw)
    assert h1.startswith("$argon2id$")
    assert h2.startswith("$argon2id$")
    assert h1 != h2
    assert verify_password(pw, h1) is True
    assert verify_password("WrongPassword#2026", h1) is False


# ==============================================================================
# 2. One-Time Bootstrap, DB Sessions, Brute-Force Lockout & Trusted Proxy IP
# ==============================================================================

def test_one_time_bootstrap_and_password_strength(client, tmp_path):
    """Verify bootstrap is disabled by default, requires one-time token when enabled, and locks after first admin."""
    orig_engine = db_base.engine
    orig_allow = settings.ALLOW_PUBLIC_BOOTSTRAP
    orig_tok = settings.BOOTSTRAP_TOKEN
    temp_db = tmp_path / "bootstrap_cold_start.db"
    temp_engine = create_engine(
        f"sqlite:///{temp_db.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 15},
    )
    db_base.engine = temp_engine
    db_base.SessionLocal.configure(bind=temp_engine)
    db_base.init_db(temp_engine)

    try:
        # Secure default: public unauthenticated bootstrap is disabled
        settings.ALLOW_PUBLIC_BOOTSTRAP = False
        settings.BOOTSTRAP_TOKEN = None
        st_disabled = client.get("/api/v1/auth/status")
        assert st_disabled.status_code == 200
        assert st_disabled.json()["initialized"] is False
        assert st_disabled.json()["bootstrap_required"] is False

        no_tok = client.post(
            "/api/v1/auth/bootstrap",
            json={"username": "attacker@org.test", "name": "Attacker", "password": "BootstrapStrong#2026"},
        )
        assert no_tok.status_code == 403

        # Configure one-time provisioning token
        prov_token = "prov-one-time-token-secure-32-chars"
        settings.BOOTSTRAP_TOKEN = prov_token
        st = client.get("/api/v1/auth/status")
        assert st.status_code == 200
        assert st.json()["initialized"] is False
        assert st.json()["bootstrap_required"] is True
        assert st.json()["bootstrap_token_required"] is True

        # Wrong provisioning token rejected
        bad_tok = client.post(
            "/api/v1/auth/bootstrap",
            headers={"X-Bootstrap-Token": "wrong-token"},
            json={"username": "firstadmin@org.test", "name": "First Admin", "password": "BootstrapStrong#2026"},
        )
        assert bad_tok.status_code == 403

        # Weak password rejected even with valid token
        weak_res = client.post(
            "/api/v1/auth/bootstrap",
            headers={"X-Bootstrap-Token": prov_token},
            json={"username": "firstadmin@org.test", "name": "First Admin", "password": "weak"},
        )
        assert weak_res.status_code == 422

        # Valid token + strong password succeeds once
        ok_res = client.post(
            "/api/v1/auth/bootstrap",
            headers={"X-Bootstrap-Token": prov_token},
            json={"username": "firstadmin@org.test", "name": "First Admin", "password": "BootstrapStrong#2026"},
        )
        assert ok_res.status_code == 201
        token = ok_res.json()["access_token"]
        assert ok_res.json()["user"]["role"] == "admin"

        # Second bootstrap attempt blocked with 409 even with valid token
        second_res = client.post(
            "/api/v1/auth/bootstrap",
            headers={"X-Bootstrap-Token": prov_token},
            json={"username": "attacker@org.test", "name": "Attacker", "password": "AttackerStrong#2026"},
        )
        assert second_res.status_code == 409

        # Token works on /auth/me
        me_res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me_res.status_code == 200
        assert me_res.json()["username"] == "firstadmin@org.test"
    finally:
        settings.ALLOW_PUBLIC_BOOTSTRAP = orig_allow
        settings.BOOTSTRAP_TOKEN = orig_tok
        temp_engine.dispose()
        db_base.engine = orig_engine
        db_base.SessionLocal.configure(bind=orig_engine)


def test_concurrent_bootstrap_never_creates_two_admins(tmp_path):
    """Ensure simultaneous bootstrap requests never create multiple admin accounts."""
    orig_engine = db_base.engine
    orig_allow = settings.ALLOW_PUBLIC_BOOTSTRAP
    orig_tok = settings.BOOTSTRAP_TOKEN
    temp_db = tmp_path / "bootstrap_race.db"
    temp_engine = create_engine(
        f"sqlite:///{temp_db.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 15},
    )
    db_base.engine = temp_engine
    db_base.SessionLocal.configure(bind=temp_engine)
    db_base.init_db(temp_engine)

    prov_token = "race-test-bootstrap-token-32-chars"
    settings.ALLOW_PUBLIC_BOOTSTRAP = False
    settings.BOOTSTRAP_TOKEN = prov_token
    barrier = threading.Barrier(8)

    def attempt(idx: int) -> int:
        local_client = TestClient(app)
        barrier.wait(timeout=5)
        res = local_client.post(
            "/api/v1/auth/bootstrap",
            headers={"X-Bootstrap-Token": prov_token},
            json={
                "username": f"racer-{idx}@org.test",
                "name": f"Racer {idx}",
                "password": "ConcurrentStrong#2026",
            },
        )
        return res.status_code

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            codes = list(pool.map(attempt, range(8)))

        assert codes.count(201) == 1, f"Expected exactly 1 success, got {codes}"
        assert all(c in (201, 409) for c in codes), f"Unexpected error status in {codes}"

        verify_db = db_base.SessionLocal()
        try:
            assert verify_db.query(User).count() == 1
            assert verify_db.query(BootstrapRecord).count() == 1
        finally:
            verify_db.close()
    finally:
        settings.ALLOW_PUBLIC_BOOTSTRAP = orig_allow
        settings.BOOTSTRAP_TOKEN = orig_tok
        temp_engine.dispose()
        db_base.engine = orig_engine
        db_base.SessionLocal.configure(bind=orig_engine)


def test_db_session_token_hashed_and_revoked_on_logout_and_pw_change(tmp_path):
    """Verify tokens are stored hashed in DB and revoked on logout and password change in isolated DB state."""
    orig_engine = db_base.engine
    temp_db = tmp_path / "session_revocation.db"
    temp_engine = create_engine(
        f"sqlite:///{temp_db.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 15},
    )
    db_base.engine = temp_engine
    db_base.SessionLocal.configure(bind=temp_engine)
    db_base.init_db(temp_engine)

    pw = "InitialStrongPass#2026"
    new_pw = "RotatedStrongPass#2026"
    uname = f"session-check-{secrets.token_hex(6)}@test.local"

    try:
        limiter.reset()
        seed_db = db_base.SessionLocal()
        try:
            org = repo.ensure_default_organization(seed_db)
            repo.create_user(
                db=seed_db,
                organization_id=org.id,
                username=uname,
                name="Session Check Analyst",
                role="analyst",
                password_hash=hash_password(pw),
            )
        finally:
            seed_db.close()

        local_client = TestClient(app)

        # 1. Login and verify only hashed session token persists in DB
        login_res = local_client.post("/api/v1/auth/login", json={"username": uname, "password": pw})
        assert login_res.status_code == 200
        token1 = login_res.json()["access_token"]

        db = db_base.SessionLocal()
        try:
            assert db.query(UserSession).filter(UserSession.token_hash == token1).first() is None
            assert repo.get_active_session_by_token_hash(db, hash_token(token1)) is not None
        finally:
            db.close()

        # 2. Explicit logout revokes session immediately
        logout_res = local_client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token1}"})
        assert logout_res.status_code == 200
        assert local_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token1}"}).status_code == 401

        # 3. Re-login and rotate password -> revokes active sessions
        login_res2 = local_client.post("/api/v1/auth/login", json={"username": uname, "password": pw})
        assert login_res2.status_code == 200
        token2 = login_res2.json()["access_token"]

        chg_res = local_client.post(
            "/api/v1/auth/change-password",
            json={"current_password": pw, "new_password": new_pw},
            headers={"Authorization": f"Bearer {token2}"},
        )
        assert chg_res.status_code == 200

        # Old token immediately rejected
        assert local_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token2}"}).status_code == 401
        # Old password rejected
        assert local_client.post("/api/v1/auth/login", json={"username": uname, "password": pw}).status_code == 401
        # New password succeeds
        relogin = local_client.post("/api/v1/auth/login", json={"username": uname, "password": new_pw})
        assert relogin.status_code == 200
    finally:
        limiter.reset()
        temp_engine.dispose()
        db_base.engine = orig_engine
        db_base.SessionLocal.configure(bind=orig_engine)


def test_login_brute_force_lockout_ignores_spoofed_forwarded_ip(client):
    """Verify DB brute-force protection locks out repeated failures even if X-Forwarded-For changes."""
    uname = "bruteforce-target@test.local"
    create_user_and_headers(uname, role="analyst", password="TargetStrongPass#2026")

    db = db_base.SessionLocal()
    db.query(LoginAttempt).delete()
    db.commit()
    db.close()

    orig_max = settings.LOGIN_MAX_FAILURES_PER_MINUTE
    orig_trust = settings.TRUST_PROXY_HEADERS
    settings.LOGIN_MAX_FAILURES_PER_MINUTE = 3
    settings.TRUST_PROXY_HEADERS = False
    try:
        for i in range(3):
            res = client.post(
                "/api/v1/auth/login",
                json={"username": uname, "password": "WrongPassword!999"},
                headers={"X-Forwarded-For": f"10.0.0.{i + 1}"},
            )
            assert res.status_code == 401

        locked = client.post(
            "/api/v1/auth/login",
            json={"username": uname, "password": "TargetStrongPass#2026"},
            headers={"X-Forwarded-For": "10.0.0.99"},
        )
        assert locked.status_code == 429
        assert locked.json()["detail"]["code"] == "BRUTE_FORCE_LOCKOUT"
    finally:
        settings.LOGIN_MAX_FAILURES_PER_MINUTE = orig_max
        settings.TRUST_PROXY_HEADERS = orig_trust
        db = db_base.SessionLocal()
        db.query(LoginAttempt).delete()
        db.commit()
        db.close()


# ==============================================================================
# 3. Fail-Closed Authentication, API Keys, Production Config & RBAC/Org Isolation
# ==============================================================================

def test_unauthenticated_access_blocked_on_all_sensitive_routes(client):
    """Ensure every protected endpoint fails closed (401) without credentials."""
    endpoints = [
        ("GET", "/api/v1/projects"),
        ("POST", "/api/v1/projects"),
        ("POST", "/api/v1/projects/by-repo"),
        ("GET", "/api/v1/projects/prj_missing"),
        ("GET", "/api/v1/projects/manifests-from-url?repo_url=https://github.com/pallets/flask"),
        ("GET", "/api/v1/projects/manifest-content-from-url?repo_url=https://github.com/pallets/flask&path=pyproject.toml"),
        ("POST", "/api/v1/projects/prj_missing/scans"),
        ("GET", "/api/v1/scans/scn_missing/status"),
        ("GET", "/api/v1/scans/scn_missing/report"),
        ("GET", "/api/v1/scans/scn_missing/findings"),
        ("GET", "/api/v1/scans/scn_missing/explain"),
        ("GET", "/api/v1/scans/scn_missing/diff"),
        ("GET", "/api/v1/scans/scn_missing/compare/scn_other"),
        ("GET", "/api/v1/scans/scn_missing/raw"),
        ("POST", "/api/v1/scans/scn_missing/simulate"),
        ("GET", "/api/v1/scans/scn_missing/attack-paths"),
        ("GET", "/api/v1/projects/prj_missing/risk-history"),
        ("GET", "/api/v1/projects/prj_missing/dependencies"),
        ("GET", "/api/v1/projects/prj_missing/policies"),
        ("POST", "/api/v1/projects/prj_missing/policies"),
        ("POST", "/api/v1/projects/prj_missing/policies/ai-generate"),
        ("DELETE", "/api/v1/projects/prj_missing/policies/pol_missing"),
        ("GET", "/api/v1/monitoring/prj_missing/status"),
        ("GET", "/api/v1/audit-logs"),
        ("POST", "/api/v1/ai/analyze"),
        ("GET", "/api/v1/ai/suggested-questions?project_id=prj_missing"),
        ("GET", "/api/v1/auth/me"),
        ("GET", "/api/v1/auth/users"),
        ("GET", "/api/v1/auth/api-keys"),
    ]
    for method, path in endpoints:
        res = client.request(method, path)
        assert res.status_code == 401, f"{method} {path} returned {res.status_code} instead of 401"


def test_api_key_fail_closed_never_uses_secret_key_and_supports_revocation(client, monkeypatch):
    """Verify legacy static SCS_API_KEY and SECRET_KEY cannot authenticate or grant admin; only scoped DB keys work."""
    orig_secret = settings.SECRET_KEY
    settings.SECRET_KEY = "super-secret-signing-key-should-never-act-as-api-key"
    monkeypatch.setenv("SCS_API_KEY", "legacy-static-global-api-key-value")
    try:
        scoped_admin_headers = create_user_and_headers(
            "api-key-admin@test.local",
            role="admin",
            org_id="org_default",
        )
        # Passing SECRET_KEY or legacy SCS_API_KEY MUST be rejected
        res_secret = client.get("/api/v1/projects", headers={"X-API-Key": settings.SECRET_KEY})
        assert res_secret.status_code == 401

        assert client.get("/api/v1/auth/users", headers={"X-API-Key": "legacy-static-global-api-key-value"}).status_code == 401
        assert client.get("/api/v1/auth/users", headers={"Authorization": "Bearer legacy-static-global-api-key-value"}).status_code == 401
        assert client.get("/api/v1/projects", headers={"X-API-Key": "legacy-static-global-api-key-value"}).status_code == 401
        assert not hasattr(settings, "API_KEY")

        # Create scoped DB API key as admin
        key_res = client.post(
            "/api/v1/auth/api-keys",
            json={"name": "CI Gate Key", "role": "analyst", "expires_in_days": 30},
            headers=scoped_admin_headers,
        )
        assert key_res.status_code == 201
        raw_key = key_res.json()["api_key"]
        key_id = key_res.json()["id"]
        assert raw_key.startswith("sck_")

        # Key authenticates API calls
        proj_res = client.get("/api/v1/projects", headers={"X-API-Key": raw_key})
        assert proj_res.status_code == 200

        # Analyst API key cannot access admin user management
        users_res = client.get("/api/v1/auth/users", headers={"X-API-Key": raw_key})
        assert users_res.status_code == 403

        # Revoke API key -> immediately rejected
        del_res = client.delete(f"/api/v1/auth/api-keys/{key_id}", headers=scoped_admin_headers)
        assert del_res.status_code == 200
        after_rev = client.get("/api/v1/projects", headers={"X-API-Key": raw_key})
        assert after_rev.status_code == 401
    finally:
        settings.SECRET_KEY = orig_secret


def test_production_config_validation_fails_closed():
    """Ensure production startup enforces SECRET_KEY, PostgreSQL, bootstrap lock, TrustedHost, and CORS."""
    valid_pg = "postgresql://sentinel:strongpass@db.internal:5432/sentinel"

    # Missing or placeholder SECRET_KEY
    with pytest.raises(RuntimeError, match="SCS_SECRET_KEY"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY=None,
            DATABASE_URL=valid_pg,
            TRUSTED_HOSTS=["sentinel.example.com"],
        ).validate_production_security()

    with pytest.raises(RuntimeError, match="SCS_SECRET_KEY"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="generate-a-strong-random-32-byte-hex-string-for-production",
            DATABASE_URL=valid_pg,
            TRUSTED_HOSTS=["sentinel.example.com"],
        ).validate_production_security()

    # Unsafe public bootstrap enabled in production
    with pytest.raises(RuntimeError, match="ALLOW_PUBLIC_BOOTSTRAP"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a" * 48,
            ALLOW_PUBLIC_BOOTSTRAP=True,
            DATABASE_URL=valid_pg,
            TRUSTED_HOSTS=["sentinel.example.com"],
        ).validate_production_security()

    # Weak bootstrap token rejected in production
    with pytest.raises(RuntimeError, match="BOOTSTRAP_TOKEN"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a" * 48,
            ALLOW_PUBLIC_BOOTSTRAP=False,
            BOOTSTRAP_TOKEN="too-short",
            DATABASE_URL=valid_pg,
            TRUSTED_HOSTS=["sentinel.example.com"],
        ).validate_production_security()

    # Ephemeral SQLite forbidden in production by default
    with pytest.raises(RuntimeError, match="SQLite"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a" * 48,
            DATABASE_URL="sqlite:///./data/sentinel.db",
            TRUSTED_HOSTS=["sentinel.example.com"],
        ).validate_production_security()

    # Wildcard CORS rejected
    with pytest.raises(RuntimeError, match="CORS"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a" * 48,
            DATABASE_URL=valid_pg,
            CORS_ORIGINS=["*"],
            TRUSTED_HOSTS=["sentinel.example.com"],
        ).validate_production_security()

    # Broad/invalid CORS regex rejected
    for bad_regex in (".*", r"^https://.*\.vercel\.app$", "[invalid"):
        with pytest.raises(RuntimeError, match="CORS_ORIGIN_REGEX"):
            Settings(
                ENVIRONMENT="production",
                SECRET_KEY="a" * 48,
                DATABASE_URL=valid_pg,
                CORS_ORIGINS=["https://sentinel.example.com"],
                CORS_ORIGIN_REGEX=bad_regex,
                TRUSTED_HOSTS=["sentinel.example.com"],
            ).validate_production_security()

    # Wildcard / empty TrustedHost rejected
    with pytest.raises(RuntimeError, match="TRUSTED_HOSTS"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a" * 48,
            DATABASE_URL=valid_pg,
            CORS_ORIGINS=["https://sentinel.example.com"],
            TRUSTED_HOSTS=["*"],
        ).validate_production_security()

    # Disabling rate limiting or setting zero/negative rate limits rejected in production
    with pytest.raises(RuntimeError, match="ENABLE_RATE_LIMITING"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a" * 48,
            DATABASE_URL=valid_pg,
            CORS_ORIGINS=["https://sentinel.example.com"],
            TRUSTED_HOSTS=["sentinel.example.com"],
            ENABLE_RATE_LIMITING=False,
        ).validate_production_security()

    with pytest.raises(RuntimeError, match="RATE_LIMIT_PER_MINUTE"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a" * 48,
            DATABASE_URL=valid_pg,
            CORS_ORIGINS=["https://sentinel.example.com"],
            TRUSTED_HOSTS=["sentinel.example.com"],
            RATE_LIMIT_PER_MINUTE=0,
        ).validate_production_security()

    # Valid production settings pass (with tightly scoped preview regex)
    Settings(
        ENVIRONMENT="production",
        SECRET_KEY="x" * 48,
        ALLOW_PUBLIC_BOOTSTRAP=False,
        DATABASE_URL=valid_pg,
        CORS_ORIGINS=["https://sentinel.example.com"],
        CORS_ORIGIN_REGEX=r"^https://sentinel-preview-[0-9]+\.example\.com$",
        TRUSTED_HOSTS=["sentinel.example.com"],
    ).validate_production_security()

    # Verify render.yaml deploys external Neon PostgreSQL via secret env var (no Render-managed DB, SQLite, or free tier)
    render_cfg = (Path(__file__).resolve().parents[2] / "render.yaml").read_text(encoding="utf-8")
    assert "databases:" not in render_cfg
    assert "fromDatabase:" not in render_cfg
    assert "sqlite" not in render_cfg.lower()
    assert "plan: free" not in render_cfg.lower()

    # Parse envVars strictly under the sentinel-backend service block
    backend_env_vars = {}
    in_backend_service = False
    in_env_vars = False
    current_key = None
    for raw_line in render_cfg.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- type:") or (not raw_line[0].isspace()):
            in_backend_service = False
            in_env_vars = False
            current_key = None
        elif stripped == "name: sentinel-backend":
            in_backend_service = True
        elif in_backend_service and stripped == "envVars:":
            in_env_vars = True
        elif in_env_vars and stripped.startswith("- key:"):
            current_key = stripped.split(":", 1)[1].strip()
            backend_env_vars[current_key] = {}
        elif in_env_vars and current_key and ":" in stripped:
            attr, val = [part.strip() for part in stripped.split(":", 1)]
            backend_env_vars[current_key][attr] = val

    assert backend_env_vars.get("SCS_DATABASE_URL", {}).get("sync") == "false"
    assert backend_env_vars.get("SCS_ALLOW_PUBLIC_BOOTSTRAP", {}).get("value") == "false"
    assert backend_env_vars.get("SCS_SECRET_KEY", {}).get("sync") == "false"
    assert backend_env_vars.get("SCS_CORS_ORIGINS", {}).get("sync") == "false"
    assert backend_env_vars.get("SCS_TRUSTED_HOSTS", {}).get("sync") == "false"
    assert "python -m app.db.init_schema" in render_cfg
    assert "SCS_SKIP_STARTUP_INIT_DB=1 uvicorn" in render_cfg


def test_rbac_and_cross_organization_ownership_isolation(client, admin_headers, analyst_headers, viewer_headers):
    """Verify RBAC role barriers and strict cross-org tenant isolation."""
    # Create org_A project and scan as admin
    proj_a = client.post(
        "/api/v1/projects",
        json={"name": "org-a-project", "environment": "production", "criticality": "high"},
        headers=admin_headers,
    )
    assert proj_a.status_code == 201
    proj_a_id = proj_a.json()["id"]

    manifest = json.dumps({"name": "org-a-app", "version": "1.0.0", "dependencies": {"express": "4.18.2"}})
    scan_a = client.post(
        f"/api/v1/projects/{proj_a_id}/scans",
        json={"raw_content": manifest},
        headers=analyst_headers,
    )
    assert scan_a.status_code == 202
    scan_a_id = scan_a.json()["scan_id"]

    pol_a = client.post(
        f"/api/v1/projects/{proj_a_id}/policies",
        json={"name": "Strict Gate", "environment": "production", "rules": {"CRITICAL": "BLOCK"}},
        headers=analyst_headers,
    )
    assert pol_a.status_code == 201
    pol_a_id = pol_a.json()["id"]

    # Create user + project in org_B
    org_b_headers = create_user_and_headers(
        "org-b-admin@other.local",
        role="admin",
        org_id="org_tenant_b",
        org_name="Tenant B",
    )
    proj_b = client.post(
        "/api/v1/projects",
        json={"name": "org-b-project", "environment": "production"},
        headers=org_b_headers,
    )
    assert proj_b.status_code == 201
    proj_b_id = proj_b.json()["id"]

    try:
        # 1. Viewer RBAC checks inside org_A
        assert client.get(f"/api/v1/projects/{proj_a_id}", headers=viewer_headers).status_code == 200
        assert client.get(f"/api/v1/scans/{scan_a_id}/report", headers=viewer_headers).status_code == 200
        assert client.post("/api/v1/projects", json={"name": "nope"}, headers=viewer_headers).status_code == 403
        assert client.post(f"/api/v1/projects/{proj_a_id}/scans", json={"raw_content": manifest}, headers=viewer_headers).status_code == 403
        assert client.post(f"/api/v1/scans/{scan_a_id}/simulate", json={"action": "remove", "component_purl": "pkg:npm/express@4.18.2"}, headers=viewer_headers).status_code == 403
        assert client.get(f"/api/v1/scans/{scan_a_id}/raw", headers=viewer_headers).status_code == 403
        assert client.get("/api/v1/audit-logs", headers=viewer_headers).status_code == 403
        assert client.get("/api/v1/auth/users", headers=viewer_headers).status_code == 403

        # 2. Analyst RBAC checks inside org_A
        assert client.get("/api/v1/audit-logs", headers=analyst_headers).status_code == 200
        assert client.get("/api/v1/auth/users", headers=analyst_headers).status_code == 403

        # 3. Cross-tenant org_B isolation against org_A resources
        assert client.get(f"/api/v1/projects/{proj_a_id}", headers=org_b_headers).status_code == 403
        assert client.get(f"/api/v1/scans/{scan_a_id}/status", headers=org_b_headers).status_code == 403
        assert client.get(f"/api/v1/scans/{scan_a_id}/report", headers=org_b_headers).status_code == 403
        assert client.get(f"/api/v1/scans/{scan_a_id}/findings", headers=org_b_headers).status_code == 403
        assert client.get(f"/api/v1/scans/{scan_a_id}/diff", headers=org_b_headers).status_code == 403
        assert client.get(f"/api/v1/scans/{scan_a_id}/raw", headers=org_b_headers).status_code == 403
        assert client.post(f"/api/v1/scans/{scan_a_id}/simulate", json={"action": "remove", "component_purl": "pkg:npm/express@4.18.2"}, headers=org_b_headers).status_code == 403
        assert client.get(f"/api/v1/scans/{scan_a_id}/attack-paths", headers=org_b_headers).status_code == 403
        assert client.get(f"/api/v1/monitoring/{proj_a_id}/status", headers=org_b_headers).status_code == 403
        assert client.get(f"/api/v1/projects/{proj_a_id}/policies", headers=org_b_headers).status_code == 403
        assert client.post("/api/v1/ai/analyze", json={"project_id": proj_a_id}, headers=org_b_headers).status_code == 403
        assert client.get(f"/api/v1/audit-logs?org_id=org_default", headers=org_b_headers).status_code == 403

        # 4. Policy IDOR check: deleting org_A's policy via org_B's project URL (or another project) fails
        assert client.delete(f"/api/v1/projects/{proj_b_id}/policies/{pol_a_id}", headers=org_b_headers).status_code == 404
        # Same org different project IDOR check
        proj_a2 = client.post("/api/v1/projects", json={"name": "org-a-2"}, headers=admin_headers).json()["id"]
        assert client.delete(f"/api/v1/projects/{proj_a2}/policies/{pol_a_id}", headers=admin_headers).status_code == 404
    finally:
        db = db_base.SessionLocal()
        try:
            extra_pids = [p.id for p in db.query(Project).filter(Project.name == "org-a-2").all()]
            for pid in [proj_a_id, proj_b_id, *extra_pids]:
                for s in db.query(Scan).filter(Scan.project_id == pid).all():
                    db.query(ScanJob).filter(ScanJob.scan_id == s.id).delete()
                    db.query(Finding).filter(Finding.scan_id == s.id).delete()
                    db.query(Component).filter(Component.scan_id == s.id).delete()
                    db.query(Dependency).filter(Dependency.scan_id == s.id).delete()
                    db.query(RiskHistory).filter(RiskHistory.scan_id == s.id).delete()
                    db.query(Scan).filter(Scan.id == s.id).delete()
                db.query(RiskHistory).filter(RiskHistory.project_id == pid).delete()
                db.query(Policy).filter(Policy.project_id == pid).delete()
                db.query(Project).filter(Project.id == pid).delete()
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()


# ==============================================================================
# 4. Webhook Fail-Closed HMAC & SSRF/Path Traversal Hardening
# ==============================================================================

def test_webhook_hmac_fail_closed_and_valid_delivery(client, monkeypatch, admin_headers):
    """Verify webhook rejects missing secret (503), bad sig (403), and accepts valid HMAC (202)."""
    orig_secret = settings.WEBHOOK_SECRET
    settings.WEBHOOK_SECRET = None
    try:
        res_unconf = client.post("/api/v1/webhooks/github", json={"repository": {"html_url": "https://github.com/x/y"}})
        assert res_unconf.status_code == 503

        settings.WEBHOOK_SECRET = "whsec_test_secret_123456"
        body = json.dumps({"after": "deadbeef1234", "repository": {"html_url": "https://github.com/acme/demo"}}).encode("utf-8")

        res_bad = client.post(
            "/api/v1/webhooks/github",
            content=body,
            headers={"X-Hub-Signature-256": "sha256=invalid", "Content-Type": "application/json"},
        )
        assert res_bad.status_code == 403

        # Create matching project and mock network manifest fetch
        proj = client.post(
            "/api/v1/projects",
            json={"name": "webhook-demo", "repo_url": "https://github.com/acme/demo"},
            headers=admin_headers,
        ).json()
        sig = "sha256=" + hmac.new(settings.WEBHOOK_SECRET.encode("utf-8"), body, hashlib.sha256).hexdigest()

        # Empty / missing manifest list must reject cleanly (422) rather than synthesizing empty package.json
        def _mock_empty_discover(url, ref=None, raise_on_error=False):
            assert ref == "deadbeef1234"
            assert raise_on_error is True
            return []

        monkeypatch.setattr("app.api.v1.webhooks._fetch_manifests_for_repo_url", _mock_empty_discover)
        res_empty = client.post(
            "/api/v1/webhooks/github",
            content=body,
            headers={"X-Hub-Signature-256": sig, "Content-Type": "application/json"},
        )
        assert res_empty.status_code == 422
        assert res_empty.json()["detail"]["code"] == "NO_SUPPORTED_MANIFEST"

        # Valid fetched manifest with valid HMAC queues durable scan (202)
        def _mock_valid_discover(url, ref=None, raise_on_error=False):
            assert ref == "deadbeef1234"
            assert raise_on_error is True
            return [{"name": "package.json", "path": "package.json", "format": "package_json", "download_url": ""}]

        def _mock_valid_content(url, path, ref=None, raise_on_error=False):
            assert ref == "deadbeef1234"
            assert raise_on_error is True
            return {
                "path": path,
                "format": "package_json",
                "ref": ref,
                "content": json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {"express": "4.19.2"}}),
            }

        monkeypatch.setattr("app.api.v1.webhooks._fetch_manifests_for_repo_url", _mock_valid_discover)
        monkeypatch.setattr("app.api.v1.webhooks._fetch_manifest_content_for_repo_url", _mock_valid_content)
        res_ok = client.post(
            "/api/v1/webhooks/github",
            content=body,
            headers={"X-Hub-Signature-256": sig, "Content-Type": "application/json"},
        )
        assert res_ok.status_code == 202
        assert res_ok.json()["status"] == "ACCEPTED"
        assert res_ok.json()["manifest_path"] == "package.json"
    finally:
        settings.WEBHOOK_SECRET = orig_secret


def test_ssrf_and_manifest_path_validation(client, admin_headers):
    """Verify non-GitHub URLs and traversal paths are blocked on manifest endpoints."""
    res_ssrf = client.get(
        "/api/v1/projects/manifests-from-url?repo_url=http://169.254.169.254/latest/meta-data",
        headers=admin_headers,
    )
    assert res_ssrf.status_code == 400

    res_trav = client.get(
        "/api/v1/projects/manifest-content-from-url?repo_url=https://github.com/pallets/flask&path=../../etc/passwd",
        headers=admin_headers,
    )
    assert res_trav.status_code == 400

    res_non_manifest = client.get(
        "/api/v1/projects/manifest-content-from-url?repo_url=https://github.com/pallets/flask&path=.env",
        headers=admin_headers,
    )
    assert res_non_manifest.status_code == 400


# ==============================================================================
# 5. Durable Scan Processing & Raw SBOM Retention Control
# ==============================================================================

def test_durable_scan_job_atomic_claim_purging_and_recovery(client, admin_headers):
    """Verify ScanJob atomic claim, raw SBOM purge on completion, and stale job recovery."""
    proj = client.post(
        "/api/v1/projects",
        json={"name": "durable-job-proj", "environment": "production"},
        headers=admin_headers,
    ).json()
    proj_id = proj["id"]

    db = db_base.SessionLocal()
    try:
        # 1. Create scan and job manually to test atomic claim & recovery
        scan = repo.create_scan(db, proj_id, input_format="package_json")
        job = repo.create_scan_job(
            db,
            scan_id=scan.id,
            project_id=proj_id,
            raw_content=json.dumps({"name": "job-app", "dependencies": {"express": "4.18.2"}}),
            max_attempts=3,
        )

        # First claim succeeds; concurrent second claim fails atomically
        claimed1 = repo.claim_scan_job(db, job.id, "worker-1")
        claimed2 = repo.claim_scan_job(db, job.id, "worker-2")
        assert claimed1 is not None
        assert claimed2 is None

        # Simulate stale crashed worker beyond lease
        claimed1.locked_at = utc_now().replace(tzinfo=None) - timedelta(seconds=600)
        db.commit()

        rec = repo.recover_stale_scan_jobs(db, lease_seconds=60)
        assert rec["requeued"] >= 1

        # Now worker executes recovered job (separate session like real worker)
        executed = execute_scan_job(scan.id, worker_id="worker-recovery")
        assert executed is True

        db.commit()
        db.expire_all()
        refreshed_scan = repo.get_scan(db, scan.id)
        refreshed_job = repo.get_scan_job_by_scan_id(db, scan.id)
        assert refreshed_scan.status == "COMPLETED"
        assert refreshed_job.status == "COMPLETED"
        # Raw SBOM purged by default (RETAIN_RAW_SBOM=False)
        assert refreshed_job.raw_content == ""
        assert refreshed_scan.raw_content_deleted is True

        raw_res = client.get(f"/api/v1/scans/{scan.id}/raw", headers=admin_headers)
        assert raw_res.status_code == 404
    finally:
        db.close()


def test_worker_lease_heartbeat_prevents_reclaim_over_300s_and_db_outage_halts(
    tmp_path, monkeypatch
):
    """Thread-safe isolated test proving >300s lease renewal, DB outage halts, and zero duplicate claims."""
    from sqlalchemy.exc import OperationalError
    from app.engine import worker as worker_mod

    orig_engine = db_base.engine
    temp_db = tmp_path / "worker_lease_isolated.db"
    temp_engine = create_engine(
        f"sqlite:///{temp_db.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 15},
    )
    db_base.engine = temp_engine
    db_base.SessionLocal.configure(bind=temp_engine)
    db_base.init_db(temp_engine)

    manifest = json.dumps({"name": "slow-app", "dependencies": {"express": "4.18.2"}})

    try:
        # Setup primitive IDs ONLY and close session before launching worker threads
        setup_db = db_base.SessionLocal()
        try:
            org = repo.ensure_default_organization(setup_db)
            proj = repo.create_project(setup_db, org.id, "long-lease-proj", environment="production")
            proj_id = str(proj.id)

            scan_long = repo.create_scan(setup_db, proj_id, input_format="package_json")
            scan_long_id = str(scan_long.id)
            job_long = repo.create_scan_job(setup_db, scan_id=scan_long_id, project_id=proj_id, raw_content=manifest, max_attempts=3)
            job_long_id = str(job_long.id)

            scan_hb = repo.create_scan(setup_db, proj_id, input_format="package_json")
            scan_hb_id = str(scan_hb.id)
            repo.create_scan_job(setup_db, scan_id=scan_hb_id, project_id=proj_id, raw_content=manifest, max_attempts=3)

            scan_outage = repo.create_scan(setup_db, proj_id, input_format="package_json")
            scan_outage_id = str(scan_outage.id)
            job_outage = repo.create_scan_job(setup_db, scan_id=scan_outage_id, project_id=proj_id, raw_content=manifest, max_attempts=3)
            job_outage_id = str(job_outage.id)
        finally:
            setup_db.close()

        # Part A: Simulated >300s execution where monotonic lease generation + renewal prevents reclaim
        ctrl_db = db_base.SessionLocal()
        try:
            orig_naive_now = repo._naive_utc_now
            t0 = utc_now().replace(tzinfo=None)
            monkeypatch.setattr(repo, "_naive_utc_now", lambda: t0)
            claimed = repo.claim_scan_job(ctrl_db, job_long_id, "worker-long")
            assert claimed is not None
            gen1 = int(claimed.lease_generation)
            assert gen1 == 1

            t_250 = t0 + timedelta(seconds=250)
            monkeypatch.setattr(repo, "_naive_utc_now", lambda: t_250)
            assert repo.renew_scan_job_lease(ctrl_db, job_long_id, "worker-long", lease_generation=gen1) is True

            t_350 = t0 + timedelta(seconds=350)
            monkeypatch.setattr(repo, "_naive_utc_now", lambda: t_350)
            rec = repo.recover_stale_scan_jobs(ctrl_db, lease_seconds=300)
            assert rec == {"requeued": 0, "failed": 0}

            # Ownership fencing & generation check reject wrong worker/generation
            assert repo.claim_scan_job(ctrl_db, job_long_id, "worker-other") is None
            assert repo.renew_scan_job_lease(ctrl_db, job_long_id, "worker-other", lease_generation=gen1) is False
            assert repo.renew_scan_job_lease(ctrl_db, job_long_id, "worker-long", lease_generation=gen1 + 99) is False
            assert repo.complete_scan_job(ctrl_db, scan_long_id, worker_id="worker-other", lease_generation=gen1) is False
            assert repo.fail_scan_job(ctrl_db, scan_long_id, "sabotage", worker_id="worker-other", lease_generation=gen1) is False
            assert repo.complete_scan_job(ctrl_db, scan_long_id, worker_id="worker-long", lease_generation=gen1) is True
        finally:
            monkeypatch.setattr(repo, "_naive_utc_now", orig_naive_now)
            ctrl_db.close()

        # Part B: Deterministic Event-synchronized daemon _LeaseHeartbeat & concurrent worker race (zero sleep)
        orig_renew = repo.renew_scan_job_lease
        hb_tick_event = threading.Event()
        worker_entered_event = threading.Event()
        allow_worker_finish_event = threading.Event()
        exec_count_lock = threading.Lock()
        exec_count = 0

        def instrumented_renew(hb_db, jid, wid, lease_generation, **kwargs):
            res = orig_renew(hb_db, jid, wid, lease_generation, **kwargs)
            if res:
                hb_tick_event.set()
            return res

        monkeypatch.setattr(repo, "renew_scan_job_lease", instrumented_renew)

        def deterministic_run_scan(sid: str, raw_content: str, run_db, should_abort=None, lease=None):
            nonlocal exec_count
            with exec_count_lock:
                exec_count += 1
            worker_entered_event.set()
            assert allow_worker_finish_event.wait(timeout=5.0), "Timed out waiting for coordinator signal"
            assert not (should_abort and should_abort())
            repo.update_scan(run_db, sid, lease=lease, status="COMPLETED", overall_score=0.0, risk_level="LOW")

        monkeypatch.setattr(worker_mod, "run_scan", deterministic_run_scan)
        start_barrier = threading.Barrier(6)

        def race_worker(idx: int) -> bool:
            start_barrier.wait(timeout=5.0)
            return worker_mod.execute_scan_job(scan_hb_id, worker_id=f"conc-{idx}", heartbeat_interval=0.02)

        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(race_worker, i) for i in range(6)]
            assert worker_entered_event.wait(timeout=5.0)
            assert hb_tick_event.wait(timeout=5.0), "Heartbeat failed to tick deterministically"

            # Verify heartbeat updated lease cleanly so recovery does not reclaim
            check_db = db_base.SessionLocal()
            try:
                assert repo.recover_stale_scan_jobs(check_db, lease_seconds=300) == {"requeued": 0, "failed": 0}
            finally:
                check_db.close()

            allow_worker_finish_event.set()
            results = [f.result(timeout=5.0) for f in futures]

        assert results.count(True) == 1
        assert exec_count == 1

        # Part C: Database outage during heartbeat renewal triggers immediate lease_lost & halts worker
        def outage_renew(hb_db, jid, wid, lease_generation, **kwargs):
            raise OperationalError("Simulated database outage", None, None)

        monkeypatch.setattr(repo, "renew_scan_job_lease", outage_renew)
        db_claim = db_base.SessionLocal()
        try:
            claimed_out = repo.claim_scan_job(db_claim, job_outage_id, "worker-outage")
            out_gen = int(claimed_out.lease_generation)
        finally:
            db_claim.close()

        hb_out = worker_mod._LeaseHeartbeat(job_outage_id, "worker-outage", out_gen, interval_seconds=0.02)
        hb_out.start()
        try:
            assert hb_out.lease_lost_event.wait(timeout=2.0), "Worker must halt on heartbeat DB outage"
        finally:
            hb_out.stop()
    finally:
        temp_engine.dispose()
        db_base.engine = orig_engine
        db_base.SessionLocal.configure(bind=orig_engine)


def test_actual_lease_expiration_enforced_before_recovery_and_stale_risk_history_cleanup(
    tmp_path, monkeypatch
):
    """Prove expired leases are rejected atomically even before recovery, and retry/fail cleans RiskHistory."""
    from app.engine import orchestrator as orch_mod
    from app.engine import worker as worker_mod

    monkeypatch.setattr(settings, "ENABLE_OSV", False)
    monkeypatch.setattr(settings, "ENABLE_NVD", False)
    monkeypatch.setattr(settings, "ENABLE_GHSA", False)
    monkeypatch.setattr(settings, "SCAN_JOB_LEASE_SECONDS", 300)

    orig_engine = db_base.engine
    temp_db = tmp_path / "lease_expiry_and_risk_cleanup.db"
    temp_engine = create_engine(
        f"sqlite:///{temp_db.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 15},
    )
    db_base.engine = temp_engine
    db_base.SessionLocal.configure(bind=temp_engine)
    db_base.init_db(temp_engine)

    manifest = json.dumps({
        "name": "expiry-app",
        "version": "1.0.0",
        "dependencies": {"express": "4.18.2", "lodash": "4.17.20"},
    })

    try:
        setup_db = db_base.SessionLocal()
        try:
            org = repo.ensure_default_organization(setup_db)
            org_id = str(org.id)
            proj = repo.create_project(setup_db, org_id, "expiry-proj", environment="production", criticality="high")
            proj_id = str(proj.id)

            # Unrelated completed baseline scan whose RiskHistory and artifacts must NEVER be deleted
            other_scan = repo.create_scan(setup_db, proj_id, input_format="package_json")
            other_scan_id = str(other_scan.id)
            orch_mod.run_scan(other_scan_id, manifest, setup_db)

            other_rh_cnt = setup_db.query(RiskHistory).filter(RiskHistory.scan_id == other_scan_id).count()
            assert other_rh_cnt == 1

            target_scan = repo.create_scan(setup_db, proj_id, input_format="package_json")
            target_scan_id = str(target_scan.id)
            target_job = repo.create_scan_job(setup_db, target_scan_id, proj_id, manifest, max_attempts=3)
            target_job_id = str(target_job.id)
        finally:
            setup_db.close()

        # Worker A claims at t0 and writes partial artifacts including stale RiskHistory + audit event
        t0 = utc_now().replace(tzinfo=None)
        monkeypatch.setattr(repo, "_naive_utc_now", lambda: t0)

        db_a = db_base.SessionLocal()
        try:
            claimed_a = repo.claim_scan_job(db_a, target_job_id, "worker-A")
            assert claimed_a is not None
            lease_a = repo.ScanLease(
                job_id=target_job_id,
                scan_id=target_scan_id,
                worker_id="worker-A",
                lease_generation=int(claimed_a.lease_generation),
                lease_seconds=300,
            )
            repo.save_components(
                db_a,
                target_scan_id,
                [{"purl": "pkg:npm/expiry-app@1.0.0", "name": "expiry-app", "version": "1.0.0", "ecosystem": "npm"}],
                lease=lease_a,
            )
            repo.save_dependencies(
                db_a,
                target_scan_id,
                [{"parent_purl": "pkg:npm/expiry-app@1.0.0", "child_purl": "pkg:npm/express@4.18.2"}],
                lease=lease_a,
            )
            repo.save_findings(
                db_a,
                target_scan_id,
                [{"component_purl": "pkg:npm/expiry-app@1.0.0", "category": "VULNERABILITY", "severity": "HIGH", "score": 75.0}],
                lease=lease_a,
            )
            repo.save_risk_history(db_a, proj_id, target_scan_id, score=75.0, risk_level="HIGH", lease=lease_a)
            repo.save_audit_event(db_a, "worker_a_partial", "scan", target_scan_id, {"stage": "partial"}, org_id=org_id, lease=lease_a)
            audit_before_expiry = db_a.query(AuditLog).count()
        finally:
            db_a.close()

        # Advance clock past SCAN_JOB_LEASE_SECONDS BEFORE recovery runs!
        t_expired = t0 + timedelta(seconds=301)
        monkeypatch.setattr(repo, "_naive_utc_now", lambda: t_expired)

        exp_db = db_base.SessionLocal()
        try:
            # Delayed heartbeat renewal must NOT resurrect an expired lease
            assert repo.renew_scan_job_lease(exp_db, target_job_id, "worker-A", lease_generation=1) is False
            job_check = exp_db.query(ScanJob).filter(ScanJob.id == target_job_id).first()
            assert job_check.locked_at == t0
            assert repo.verify_scan_job_owner(exp_db, target_scan_id, "worker-A", lease_generation=1) is False

            # Every fenced write operation rejects expired lease at DB transaction boundary
            with pytest.raises(repo.StaleLeaseError):
                repo.save_components(exp_db, target_scan_id, [{"purl": "pkg:npm/x@1", "name": "x", "version": "1"}], lease=lease_a)
            with pytest.raises(repo.StaleLeaseError):
                repo.save_dependencies(exp_db, target_scan_id, [{"parent_purl": "a", "child_purl": "b"}], lease=lease_a)
            with pytest.raises(repo.StaleLeaseError):
                repo.save_findings(exp_db, target_scan_id, [{"component_purl": "pkg:npm/x@1", "category": "VULNERABILITY", "severity": "LOW", "score": 1.0}], lease=lease_a)
            with pytest.raises(repo.StaleLeaseError):
                repo.save_risk_history(exp_db, proj_id, target_scan_id, score=10.0, risk_level="LOW", lease=lease_a)
            with pytest.raises(repo.StaleLeaseError):
                repo.save_audit_event(exp_db, "late_audit", "scan", target_scan_id, {"bad": True}, lease=lease_a)
            with pytest.raises(repo.StaleLeaseError):
                repo.update_scan(exp_db, target_scan_id, lease=lease_a, status="COMPLETED")
            with pytest.raises(repo.StaleLeaseError):
                repo.cleanup_partial_scan_artifacts(exp_db, target_scan_id, lease=lease_a)

            # Completion & failure must reject expired lease even before recovery
            assert repo.complete_scan_job(exp_db, target_scan_id, worker_id="worker-A", lease_generation=1) is False
            assert repo.fail_scan_job(exp_db, target_scan_id, "late fail", worker_id="worker-A", lease_generation=1) is False
        finally:
            exp_db.close()

        # Recovery reclaims expired job AND removes partial artifacts including stale RiskHistory,
        # while preserving audit logs and unrelated scans' RiskHistory
        rec_db = db_base.SessionLocal()
        try:
            assert repo.recover_stale_scan_jobs(rec_db, lease_seconds=300) == {"requeued": 1, "failed": 0}
            assert rec_db.query(RiskHistory).filter(RiskHistory.scan_id == target_scan_id).count() == 0
            assert rec_db.query(Component).filter(Component.scan_id == target_scan_id).count() == 0
            assert rec_db.query(Dependency).filter(Dependency.scan_id == target_scan_id).count() == 0
            assert rec_db.query(Finding).filter(Finding.scan_id == target_scan_id).count() == 0
            assert rec_db.query(RiskHistory).filter(RiskHistory.scan_id == other_scan_id).count() == 1
            assert rec_db.query(AuditLog).count() == audit_before_expiry
        finally:
            rec_db.close()

        # Worker B recovers & claims (gen=2) and executes cleanly; Worker A cannot complete/fail Worker B's job
        assert worker_mod.execute_scan_job(target_scan_id, worker_id="worker-B", heartbeat_interval=1.0) is True
        post_db = db_base.SessionLocal()
        try:
            assert repo.complete_scan_job(post_db, target_scan_id, worker_id="worker-A", lease_generation=1) is False
            assert repo.fail_scan_job(post_db, target_scan_id, "hijack", worker_id="worker-A", lease_generation=1) is False
            assert repo.get_scan(post_db, target_scan_id).status == "COMPLETED"
            assert post_db.query(RiskHistory).filter(RiskHistory.scan_id == target_scan_id).count() == 1
            assert post_db.query(RiskHistory).filter(RiskHistory.scan_id == other_scan_id).count() == 1

            # Also verify cleanup_partial_scan_artifacts on a failed scan clears its partial RiskHistory
            # while keeping unrelated scan RiskHistory and audit logs intact
            fail_scan = repo.create_scan(post_db, proj_id, input_format="package_json")
            fail_scan_id = str(fail_scan.id)
            fail_job = repo.create_scan_job(post_db, fail_scan_id, proj_id, manifest, max_attempts=2)
            claimed_f = repo.claim_scan_job(post_db, str(fail_job.id), "worker-fail")
            lease_f = repo.ScanLease(
                job_id=str(fail_job.id),
                scan_id=fail_scan_id,
                worker_id="worker-fail",
                lease_generation=int(claimed_f.lease_generation),
                lease_seconds=300,
            )
            repo.save_risk_history(post_db, proj_id, fail_scan_id, score=55.0, risk_level="MEDIUM", lease=lease_f)
            repo.save_audit_event(post_db, "fail_scan_started", "scan", fail_scan_id, {}, org_id=org_id, lease=lease_f)
            prev_audit_ids = {str(a.id) for a in post_db.query(AuditLog).all()}

            orch_mod._fail_scan(post_db, fail_scan_id, "SCAN_ERROR", "simulated stage error", lease=lease_f)
            assert repo.get_scan(post_db, fail_scan_id).status == "FAILED"
            assert post_db.query(RiskHistory).filter(RiskHistory.scan_id == fail_scan_id).count() == 0
            assert post_db.query(RiskHistory).filter(RiskHistory.scan_id == target_scan_id).count() == 1
            assert post_db.query(RiskHistory).filter(RiskHistory.scan_id == other_scan_id).count() == 1
            after_audit_ids = {str(a.id) for a in post_db.query(AuditLog).all()}
            assert prev_audit_ids.issubset(after_audit_ids)
            assert len(after_audit_ids) == len(prev_audit_ids) + 1
        finally:
            post_db.close()
    finally:
        temp_engine.dispose()
        db_base.engine = orig_engine
        db_base.SessionLocal.configure(bind=orig_engine)


def test_worker_fencing_rejects_stale_writes_at_db_boundary_and_idempotent_persistence(
    tmp_path, monkeypatch
):
    """Simulate Worker A pause -> heartbeat -> expiry/recovery -> Worker B takeover -> Worker A write rejection."""
    from sqlalchemy.exc import IntegrityError
    from app.engine import orchestrator as orch_mod
    from app.engine import worker as worker_mod

    monkeypatch.setattr(settings, "ENABLE_OSV", False)
    monkeypatch.setattr(settings, "ENABLE_NVD", False)
    monkeypatch.setattr(settings, "ENABLE_GHSA", False)
    monkeypatch.setattr(settings, "SCAN_JOB_LEASE_SECONDS", 300)

    orig_engine = db_base.engine
    temp_db = tmp_path / "worker_fencing_idempotent.db"
    temp_engine = create_engine(
        f"sqlite:///{temp_db.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 15},
    )
    db_base.engine = temp_engine
    db_base.SessionLocal.configure(bind=temp_engine)
    db_base.init_db(temp_engine)

    manifest = json.dumps({
        "name": "fencing-app",
        "version": "1.0.0",
        "dependencies": {"express": "4.18.2", "lodash": "4.17.20"},
    })

    paused_mid = threading.Event()
    hijack_done = threading.Event()
    hb_renewed = threading.Event()
    t_a: threading.Thread | None = None

    try:
        # Seed baseline scan ('other_scan') whose artifacts must NEVER be touched by recovery/retry
        setup_db = db_base.SessionLocal()
        try:
            org = repo.ensure_default_organization(setup_db)
            proj = repo.create_project(setup_db, org.id, "fencing-proj", environment="production", criticality="high")
            proj_id = str(proj.id)

            other_scan = repo.create_scan(setup_db, proj_id, input_format="package_json")
            other_scan_id = str(other_scan.id)
            orch_mod.run_scan(other_scan_id, manifest, setup_db)

            other_comp_cnt = setup_db.query(Component).filter(Component.scan_id == other_scan_id).count()
            other_dep_cnt = setup_db.query(Dependency).filter(Dependency.scan_id == other_scan_id).count()
            other_fnd_cnt = setup_db.query(Finding).filter(Finding.scan_id == other_scan_id).count()
            assert other_comp_cnt >= 3

            target_scan = repo.create_scan(setup_db, proj_id, input_format="package_json")
            target_scan_id = str(target_scan.id)
            target_job = repo.create_scan_job(setup_db, target_scan_id, proj_id, manifest, max_attempts=3)
            target_job_id = str(target_job.id)
        finally:
            setup_db.close()

        # Worker A claims (gen=1), persists partial Stage 2 components & dependencies, then stalls
        db_a = db_base.SessionLocal()
        try:
            claimed_a = repo.claim_scan_job(db_a, target_job_id, "worker-A")
            assert claimed_a is not None
            lease_a = repo.ScanLease(
                job_id=target_job_id,
                scan_id=target_scan_id,
                worker_id="worker-A",
                lease_generation=int(claimed_a.lease_generation),
                lease_seconds=300,
            )
            assert lease_a.lease_generation == 1
            db_a.expunge(claimed_a)

            repo.save_components(
                db_a,
                target_scan_id,
                [
                    {"purl": "pkg:npm/fencing-app@1.0.0", "name": "fencing-app", "version": "1.0.0", "ecosystem": "npm", "scope": "root", "is_direct": True},
                    {"purl": "pkg:npm/express@4.18.2", "name": "express", "version": "4.18.2", "ecosystem": "npm", "scope": "runtime", "is_direct": True},
                ],
                lease=lease_a,
            )
            repo.save_dependencies(
                db_a,
                target_scan_id,
                [{"parent_purl": "pkg:npm/fencing-app@1.0.0", "child_purl": "pkg:npm/express@4.18.2"}],
                lease=lease_a,
            )
            repo.save_risk_history(db_a, proj_id, target_scan_id, score=40.0, risk_level="MEDIUM", lease=lease_a)
            repo.update_scan(db_a, target_scan_id, lease=lease_a, status="ENRICHING")

            db_a.query(ScanJob).filter(ScanJob.id == target_job_id).update(
                {ScanJob.locked_at: utc_now().replace(tzinfo=None) - timedelta(seconds=600)},
                synchronize_session=False,
            )
            db_a.commit()
        finally:
            db_a.close()

        rec_db = db_base.SessionLocal()
        try:
            assert repo.recover_stale_scan_jobs(rec_db, lease_seconds=300) == {"requeued": 1, "failed": 0}
        finally:
            rec_db.close()

        assert worker_mod.execute_scan_job(target_scan_id, worker_id="worker-B", heartbeat_interval=1.0) is True

        stale_db = db_base.SessionLocal()
        try:
            with pytest.raises(repo.StaleLeaseError):
                repo.save_components(
                    stale_db,
                    target_scan_id,
                    [{"purl": "pkg:npm/bogus@0.0.1", "name": "bogus", "version": "0.0.1", "ecosystem": "npm"}],
                    lease=lease_a,
                )
            with pytest.raises(repo.StaleLeaseError):
                repo.save_dependencies(
                    stale_db,
                    target_scan_id,
                    [{"parent_purl": "pkg:npm/a@1", "child_purl": "pkg:npm/b@1"}],
                    lease=lease_a,
                )
            with pytest.raises(repo.StaleLeaseError):
                repo.save_findings(
                    stale_db,
                    target_scan_id,
                    [{"component_purl": "pkg:npm/bogus@0.0.1", "category": "VULNERABILITY", "severity": "LOW", "score": 1.0}],
                    lease=lease_a,
                )
            with pytest.raises(repo.StaleLeaseError):
                repo.update_scan(stale_db, target_scan_id, lease=lease_a, status="FAILED", overall_score=0.0)
            with pytest.raises(repo.StaleLeaseError):
                repo.save_risk_history(stale_db, proj_id, target_scan_id, score=0.0, risk_level="LOW", lease=lease_a)

            assert repo.complete_scan_job(stale_db, target_scan_id, worker_id="worker-A", lease_generation=1) is False
            assert repo.fail_scan_job(stale_db, target_scan_id, "late fail", worker_id="worker-A", lease_generation=1) is False
        finally:
            stale_db.close()

        verify_db = db_base.SessionLocal()
        try:
            final_scan = repo.get_scan(verify_db, target_scan_id)
            final_job = repo.get_scan_job_by_scan_id(verify_db, target_scan_id)
            assert final_scan.status == "COMPLETED"
            assert final_job.status == "COMPLETED"
            assert final_job.lease_generation == 2

            assert verify_db.query(Component).filter(Component.scan_id == target_scan_id).count() == other_comp_cnt
            assert verify_db.query(Dependency).filter(Dependency.scan_id == target_scan_id).count() == other_dep_cnt
            assert verify_db.query(Finding).filter(Finding.scan_id == target_scan_id).count() == other_fnd_cnt
            assert verify_db.query(RiskHistory).filter(RiskHistory.scan_id == target_scan_id).count() == 1

            dup = Component(
                id="cmp_dup_force",
                scan_id=target_scan_id,
                purl="pkg:npm/express@4.18.2",
                name="express",
                version="4.18.2",
                ecosystem="npm",
            )
            verify_db.add(dup)
            with pytest.raises(IntegrityError):
                verify_db.commit()
            verify_db.rollback()

            assert verify_db.query(Component).filter(Component.scan_id == other_scan_id).count() == other_comp_cnt
            assert verify_db.query(Dependency).filter(Dependency.scan_id == other_scan_id).count() == other_dep_cnt
            assert verify_db.query(Finding).filter(Finding.scan_id == other_scan_id).count() == other_fnd_cnt
        finally:
            verify_db.close()

        # Deterministic live thread takeover mid-orchestrator via Event barriers & controlled heartbeat
        race_db = db_base.SessionLocal()
        try:
            race_scan = repo.create_scan(race_db, proj_id, input_format="package_json")
            race_scan_id = str(race_scan.id)
            race_job = repo.create_scan_job(race_db, race_scan_id, proj_id, manifest, max_attempts=3)
            race_job_id = str(race_job.id)
        finally:
            race_db.close()

        orig_renew = repo.renew_scan_job_lease
        hb_gate = threading.Event()
        hb_gate.set()

        def controlled_renew(hb_db, jid, wid, lease_generation, **kwargs):
            # When Worker A pauses, allow one confirmed heartbeat tick, then pause further renewals until takeover
            if wid == "worker-A" and jid == race_job_id:
                if not hb_gate.is_set():
                    return False
                ok = orig_renew(hb_db, jid, wid, lease_generation, **kwargs)
                if ok:
                    hb_renewed.set()
                return ok
            return orig_renew(hb_db, jid, wid, lease_generation=lease_generation, **kwargs)

        monkeypatch.setattr(repo, "renew_scan_job_lease", controlled_renew)

        orig_calc_risk = orch_mod.calculate_risk
        stale_write_rejected = False

        def paused_calc_risk(*args, **kwargs):
            nonlocal stale_write_rejected
            if threading.current_thread().name == "stale-worker-a":
                paused_mid.set()
                assert hijack_done.wait(timeout=10.0), "Timed out waiting for Worker B takeover"
                # Explicitly prove stale Worker A's DB write is rejected upon resume
                resume_db = db_base.SessionLocal()
                try:
                    try:
                        repo.save_components(
                            resume_db,
                            race_scan_id,
                            [{"purl": "pkg:npm/stale@0.0.0", "name": "stale", "version": "0.0.0"}],
                            lease=repo.ScanLease(job_id=race_job_id, scan_id=race_scan_id, worker_id="worker-A", lease_generation=1),
                        )
                    except repo.StaleLeaseError:
                        stale_write_rejected = True
                finally:
                    resume_db.close()
            return orig_calc_risk(*args, **kwargs)

        monkeypatch.setattr(orch_mod, "calculate_risk", paused_calc_risk)

        worker_a_outcome: dict[str, bool] = {}

        def run_a():
            worker_a_outcome["ok"] = worker_mod.execute_scan_job(
                race_scan_id, worker_id="worker-A", heartbeat_interval=0.05
            )

        t_a = threading.Thread(target=run_a, name="stale-worker-a", daemon=True)
        t_a.start()
        assert paused_mid.wait(timeout=5.0), "Worker A did not reach SCORING synchronization point"
        assert hb_renewed.wait(timeout=5.0), "Worker A heartbeat did not confirm active renewal before pause"

        # Stop Worker A renewals, expire Worker A's lease, recover job, and complete under Worker B
        hb_gate.clear()
        ctrl = db_base.SessionLocal()
        try:
            ctrl.query(ScanJob).filter(ScanJob.id == race_job_id).update(
                {ScanJob.locked_at: utc_now().replace(tzinfo=None) - timedelta(seconds=600)},
                synchronize_session=False,
            )
            ctrl.commit()
            assert repo.recover_stale_scan_jobs(ctrl, lease_seconds=300)["requeued"] == 1
        finally:
            ctrl.close()

        assert worker_mod.execute_scan_job(race_scan_id, worker_id="worker-B", heartbeat_interval=5.0) is True
        hijack_done.set()
        t_a.join(timeout=5.0)
        assert not t_a.is_alive()

        assert stale_write_rejected is True
        assert worker_a_outcome.get("ok") is False

        post_db = db_base.SessionLocal()
        try:
            assert repo.get_scan(post_db, race_scan_id).status == "COMPLETED"
            assert post_db.query(ScanJob).filter(ScanJob.id == race_job_id).first().lease_generation == 2
            assert post_db.query(Component).filter(Component.scan_id == race_scan_id).count() == other_comp_cnt
            assert post_db.query(Dependency).filter(Dependency.scan_id == race_scan_id).count() == other_dep_cnt
            assert post_db.query(Finding).filter(Finding.scan_id == race_scan_id).count() == other_fnd_cnt
            assert post_db.query(RiskHistory).filter(RiskHistory.scan_id == race_scan_id).count() == 1
        finally:
            post_db.close()
    finally:
        hijack_done.set()
        if t_a is not None and t_a.is_alive():
            t_a.join(timeout=5.0)
        temp_engine.dispose()
        db_base.engine = orig_engine
        db_base.SessionLocal.configure(bind=orig_engine)


def test_worker_ownership_mandatory_identity_generation_and_fail_closed(tmp_path, monkeypatch):
    """Enforce mandatory worker_id & lease_generation across all worker-owned DB operations (Tests A-E)."""
    from app.engine import worker as worker_mod

    monkeypatch.setattr(settings, "ENABLE_OSV", False)
    monkeypatch.setattr(settings, "ENABLE_NVD", False)
    monkeypatch.setattr(settings, "ENABLE_GHSA", False)
    monkeypatch.setattr(settings, "SCAN_JOB_LEASE_SECONDS", 300)

    orig_engine = db_base.engine
    temp_db = tmp_path / "worker_ownership_enforcement.db"
    temp_engine = create_engine(
        f"sqlite:///{temp_db.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 15},
    )
    db_base.engine = temp_engine
    db_base.SessionLocal.configure(bind=temp_engine)
    db_base.init_db(temp_engine)

    manifest = json.dumps({"name": "own-app", "version": "1.0.0", "dependencies": {"express": "4.18.2"}})

    def _new_scan_and_job(session, suffix: str) -> tuple[str, str, str]:
        org = repo.ensure_default_organization(session)
        proj = repo.create_project(session, org.id, f"own-proj-{suffix}", environment="production")
        scan = repo.create_scan(session, str(proj.id), input_format="package_json")
        job = repo.create_scan_job(session, str(scan.id), str(proj.id), manifest, max_attempts=3)
        return str(proj.id), str(scan.id), str(job.id)

    try:
        t0 = utc_now().replace(tzinfo=None)
        monkeypatch.setattr(repo, "_naive_utc_now", lambda: t0)

        db = db_base.SessionLocal()
        try:
            proj_id, scan_a_id, job_a_id = _new_scan_and_job(db, "a")
            claimed_a = repo.claim_scan_job(db, job_a_id, "worker-A")
            assert claimed_a is not None
            assert int(claimed_a.lease_generation) == 1

            # --- TEST A: Missing, None, empty, whitespace, and invalid generation rejected ---
            with pytest.raises(TypeError):
                repo.complete_scan_job(db, scan_a_id)
            with pytest.raises(TypeError):
                repo.complete_scan_job(db, scan_a_id, "worker-A")
            with pytest.raises(TypeError):
                repo.fail_scan_job(db, scan_a_id, "err")
            with pytest.raises(TypeError):
                repo.fail_scan_job(db, scan_a_id, "err", "worker-A")
            with pytest.raises(TypeError):
                repo.renew_scan_job_lease(db, job_a_id)
            with pytest.raises(TypeError):
                repo.renew_scan_job_lease(db, job_a_id, "worker-A")
            with pytest.raises(TypeError):
                repo.verify_scan_job_owner(db, scan_a_id)
            with pytest.raises(TypeError):
                repo.verify_scan_job_owner(db, scan_a_id, "worker-A")
            with pytest.raises(TypeError):
                repo._active_lease_filters(cutoff=t0)

            for bad_wid in (None, "", "   ", "\t\n", 123):
                with pytest.raises(ValueError):
                    repo.complete_scan_job(db, scan_a_id, bad_wid, 1)
                with pytest.raises(ValueError):
                    repo.fail_scan_job(db, scan_a_id, "err", bad_wid, 1)
                with pytest.raises(ValueError):
                    repo.renew_scan_job_lease(db, job_a_id, bad_wid, 1)
                with pytest.raises(ValueError):
                    repo.verify_scan_job_owner(db, scan_a_id, bad_wid, 1)
                with pytest.raises(ValueError):
                    repo._active_lease_filters(worker_id=bad_wid, lease_generation=1, cutoff=t0)
                with pytest.raises(ValueError):
                    repo.ScanLease(job_id=job_a_id, scan_id=scan_a_id, worker_id=bad_wid, lease_generation=1)
                with pytest.raises(ValueError):
                    repo.claim_scan_job(db, job_a_id, bad_wid)

            for bad_gen in (None, 0, -1, False, True, "1", 1.5):
                with pytest.raises(ValueError):
                    repo.complete_scan_job(db, scan_a_id, "worker-A", bad_gen)
                with pytest.raises(ValueError):
                    repo.fail_scan_job(db, scan_a_id, "err", "worker-A", bad_gen)
                with pytest.raises(ValueError):
                    repo.renew_scan_job_lease(db, job_a_id, "worker-A", bad_gen)
                with pytest.raises(ValueError):
                    repo.verify_scan_job_owner(db, scan_a_id, "worker-A", bad_gen)
                with pytest.raises(ValueError):
                    repo._active_lease_filters(worker_id="worker-A", lease_generation=bad_gen, cutoff=t0)
                with pytest.raises(ValueError):
                    repo.ScanLease(job_id=job_a_id, scan_id=scan_a_id, worker_id="worker-A", lease_generation=bad_gen)

            # Empty/whitespace worker_id explicitly passed to execute_scan_job must also fail closed
            with pytest.raises(ValueError):
                worker_mod.execute_scan_job(scan_a_id, worker_id="")
            with pytest.raises(ValueError):
                worker_mod.execute_scan_job(scan_a_id, worker_id="   ")

            # Unleased writes (lease=None) to a worker-owned ScanJob must reject fail-closed
            with pytest.raises(repo.StaleLeaseError):
                repo.save_components(db, scan_a_id, [{"purl": "pkg:npm/x@1", "name": "x", "version": "1"}], lease=None)
            with pytest.raises(repo.StaleLeaseError):
                repo.update_scan(db, scan_a_id, lease=None, status="COMPLETED")
            with pytest.raises(repo.StaleLeaseError):
                repo.cleanup_partial_scan_artifacts(db, scan_a_id, lease=None)

            # Verify job A stayed completely untouched after all rejected attempts
            job_check = db.query(ScanJob).filter(ScanJob.id == job_a_id).first()
            assert job_check.status == "RUNNING"
            assert job_check.locked_by == "worker-A"
            assert job_check.lease_generation == 1

            # --- TEST B: Incorrect worker identity rejection ---
            assert repo.complete_scan_job(db, scan_a_id, "worker-B", 1) is False
            assert repo.fail_scan_job(db, scan_a_id, "err", "worker-B", 1) is False
            assert repo.renew_scan_job_lease(db, job_a_id, "worker-B", 1) is False
            assert repo.verify_scan_job_owner(db, scan_a_id, "worker-B", 1) is False
            bad_lease_b = repo.ScanLease(job_id=job_a_id, scan_id=scan_a_id, worker_id="worker-B", lease_generation=1)
            with pytest.raises(repo.StaleLeaseError):
                repo.save_components(db, scan_a_id, [{"purl": "pkg:npm/x@1", "name": "x", "version": "1"}], lease=bad_lease_b)

            # --- TEST C: Stale generation rejection after expiry & Worker B recovery ---
            t_exp = t0 + timedelta(seconds=301)
            monkeypatch.setattr(repo, "_naive_utc_now", lambda: t_exp)
            assert repo.recover_stale_scan_jobs(db, lease_seconds=300) == {"requeued": 1, "failed": 0}
            claimed_b = repo.claim_scan_job(db, job_a_id, "worker-B")
            assert claimed_b is not None
            assert int(claimed_b.lease_generation) == 2

            stale_lease_a = repo.ScanLease(job_id=job_a_id, scan_id=scan_a_id, worker_id="worker-A", lease_generation=1)
            assert repo.complete_scan_job(db, scan_a_id, "worker-A", 1) is False
            assert repo.fail_scan_job(db, scan_a_id, "late fail", "worker-A", 1) is False
            assert repo.renew_scan_job_lease(db, job_a_id, "worker-A", 1) is False
            assert repo.verify_scan_job_owner(db, scan_a_id, "worker-A", 1) is False
            # Worker B also rejected if using stale generation=1
            assert repo.complete_scan_job(db, scan_a_id, "worker-B", 1) is False
            assert repo.verify_scan_job_owner(db, scan_a_id, "worker-B", 1) is False
            with pytest.raises(repo.StaleLeaseError):
                repo.save_findings(
                    db,
                    scan_a_id,
                    [{"component_purl": "pkg:npm/x@1", "category": "VULNERABILITY", "severity": "LOW", "score": 1.0}],
                    lease=stale_lease_a,
                )

            # --- TEST D: Correct owner succeeds ---
            assert repo.verify_scan_job_owner(db, scan_a_id, "worker-B", 2) is True
            t_renew = t_exp + timedelta(seconds=100)
            monkeypatch.setattr(repo, "_naive_utc_now", lambda: t_renew)
            assert repo.renew_scan_job_lease(db, job_a_id, "worker-B", 2) is True

            valid_lease_b = repo.ScanLease(job_id=job_a_id, scan_id=scan_a_id, worker_id="worker-B", lease_generation=2)
            repo.save_components(
                db,
                scan_a_id,
                [{"purl": "pkg:npm/own-app@1.0.0", "name": "own-app", "version": "1.0.0", "ecosystem": "npm"}],
                lease=valid_lease_b,
            )
            repo.update_scan(db, scan_a_id, lease=valid_lease_b, status="COMPLETED", overall_score=0.0, risk_level="LOW")
            assert repo.complete_scan_job(db, scan_a_id, "worker-B", 2) is True

            # Already COMPLETED job must reject all ownership operations
            assert repo.complete_scan_job(db, scan_a_id, "worker-B", 2) is False
            assert repo.fail_scan_job(db, scan_a_id, "late", "worker-B", 2) is False
            assert repo.renew_scan_job_lease(db, job_a_id, "worker-B", 2) is False
            assert repo.verify_scan_job_owner(db, scan_a_id, "worker-B", 2) is False

            # Also verify already FAILED job rejects all ownership operations
            _, scan_fail_id, job_fail_id = _new_scan_and_job(db, "fail")
            claimed_f = repo.claim_scan_job(db, job_fail_id, "worker-F")
            assert claimed_f is not None
            assert repo.fail_scan_job(db, scan_fail_id, "fatal parse error", "worker-F", int(claimed_f.lease_generation)) is True
            assert repo.fail_scan_job(db, scan_fail_id, "dup", "worker-F", 1) is False
            assert repo.complete_scan_job(db, scan_fail_id, "worker-F", 1) is False
            assert repo.renew_scan_job_lease(db, job_fail_id, "worker-F", 1) is False
            assert repo.verify_scan_job_owner(db, scan_fail_id, "worker-F", 1) is False

            # --- TEST E: Expired lease rejection before recovery ---
            _, scan_e_id, job_e_id = _new_scan_and_job(db, "exp")
            t_start_e = t_renew
            monkeypatch.setattr(repo, "_naive_utc_now", lambda: t_start_e)
            claimed_e = repo.claim_scan_job(db, job_e_id, "worker-E")
            assert claimed_e is not None
            lease_e = repo.ScanLease(job_id=job_e_id, scan_id=scan_e_id, worker_id="worker-E", lease_generation=1)

            monkeypatch.setattr(repo, "_naive_utc_now", lambda: t_start_e + timedelta(seconds=300))
            assert repo.renew_scan_job_lease(db, job_e_id, "worker-E", 1) is False
            assert repo.verify_scan_job_owner(db, scan_e_id, "worker-E", 1) is False
            with pytest.raises(repo.StaleLeaseError):
                repo.save_components(db, scan_e_id, [{"purl": "pkg:npm/z@1", "name": "z", "version": "1"}], lease=lease_e)
            with pytest.raises(repo.StaleLeaseError):
                repo.update_scan(db, scan_e_id, lease=lease_e, status="COMPLETED")
            assert repo.complete_scan_job(db, scan_e_id, "worker-E", 1) is False
            assert repo.fail_scan_job(db, scan_e_id, "expired fail", "worker-E", 1) is False
        finally:
            db.close()
    finally:
        temp_engine.dispose()
        db_base.engine = orig_engine
        db_base.SessionLocal.configure(bind=orig_engine)


# ==============================================================================
# 6. Risk Scoring Evidence Calibration & Non-Dilution
# ==============================================================================

def test_risk_scoring_prevents_critical_and_malicious_dilution():
    """Confirmed CRITICAL CVEs and malicious packages must NEVER dilute to LOW/MEDIUM."""
    # Single CRITICAL vulnerability without findings in other categories
    crit_cve = calculate_risk([
        {
            "category": "VULNERABILITY",
            "severity": "CRITICAL",
            "score": 95.0,
            "confidence": 0.95,
            "cve_id": "CVE-2024-0001",
            "component_name": "openssl",
            "title": "Remote Code Execution",
            "evidence": {"source": "local", "is_kev": False, "cve_id": "CVE-2024-0001"},
        }
    ])
    assert crit_cve["risk_score"] >= 82.0
    assert crit_cve["risk_level"] == "CRITICAL"
    assert evaluate_policy(crit_cve["risk_level"], crit_cve["risk_score"], "production")["decision"] == "BLOCK"

    # Single malicious reputation package (previously scored 10.0 LOW!)
    mal_pkg = calculate_risk([
        {
            "category": "REPUTATION",
            "severity": "CRITICAL",
            "score": 95.0,
            "confidence": 0.9,
            "component_name": "flatmap-stream",
            "title": "Malicious package",
            "evidence": {"source": "reputation_db", "status": "malicious"},
        }
    ])
    assert mal_pkg["risk_score"] >= 90.0
    assert mal_pkg["risk_level"] == "CRITICAL"
    assert evaluate_policy(mal_pkg["risk_level"], mal_pkg["risk_score"], "production")["decision"] == "BLOCK"

    # Single HIGH vulnerability
    high_cve = calculate_risk([
        {
            "category": "VULNERABILITY",
            "severity": "HIGH",
            "score": 75.0,
            "confidence": 0.95,
            "cve_id": "CVE-2021-23337",
            "component_name": "lodash",
            "title": "Prototype Pollution",
            "evidence": {"source": "local", "is_kev": False, "cve_id": "CVE-2021-23337"},
        }
    ])
    assert high_cve["risk_score"] >= 62.0
    assert high_cve["risk_level"] == "HIGH"

    # Clean scan with verified providers reports COMPLETE rather than MINIMAL
    clean = calculate_risk([], provider_status={"all_succeeded": True, "any_failed": False})
    assert clean["risk_score"] == 0.0
    assert clean["data_quality"] == "COMPLETE"


def test_risk_scoring_calibrates_low_confidence_and_unverified_heuristics():
    """Low-confidence or unverified CRITICAL heuristics must not force CRITICAL dominance floors."""
    # Unverified CRITICAL behavioral heuristic with low confidence
    noisy_behavioral = calculate_risk([
        {
            "category": "BEHAVIORAL",
            "severity": "CRITICAL",
            "score": 85.0,
            "confidence": 0.35,
            "component_name": "noisy-helper",
            "title": "Possible install script pattern",
            "evidence": {"source": "static_analysis", "verified": False},
        }
    ])
    assert noisy_behavioral["risk_score"] < 40.0
    assert noisy_behavioral["risk_level"] in ("LOW", "MEDIUM")

    # Unverified typosquatting alert labeled CRITICAL without verified=True
    unverified_typo = calculate_risk([
        {
            "category": "TYPOSQUATTING",
            "severity": "CRITICAL",
            "score": 80.0,
            "confidence": 0.60,
            "component_name": "reqests-custom",
            "title": "Potential typosquat candidate",
            "evidence": {"source": "typosquatting_analysis", "edit_distance": 1},
        }
    ])
    assert unverified_typo["risk_score"] < 40.0

    # Low-confidence unverified CVE claim does not trigger CRITICAL floor
    weak_vuln = calculate_risk([
        {
            "category": "VULNERABILITY",
            "severity": "CRITICAL",
            "score": 90.0,
            "confidence": 0.30,
            "component_name": "mystery-pkg",
            "title": "Unverified heuristic match",
            "evidence": {"source": "heuristic", "verified": False},
        }
    ])
    assert weak_vuln["risk_score"] < 60.0

    # Explicitly verified high-confidence CRITICAL behavioral threat STILL enforces floor
    confirmed_behavioral = calculate_risk([
        {
            "category": "BEHAVIORAL",
            "severity": "CRITICAL",
            "score": 92.0,
            "confidence": 0.90,
            "component_name": "evil-postinstall",
            "title": "Verified credential exfiltration hook",
            "evidence": {"source": "static_analysis", "verified": True},
        }
    ])
    assert confirmed_behavioral["risk_score"] >= 82.0
    assert confirmed_behavioral["risk_level"] == "CRITICAL"


# ==============================================================================
# 7. Reproducible Seed Strategy, Sanitization & Migration FK Verification
# ==============================================================================

def test_legacy_sqlite_table_rebuild_migrates_missing_fks_and_reconciles_dangling_refs(
    tmp_path, caplog
):
    """Prove legacy SQLite schemas with missing FK constraints on existing columns rebuild cleanly."""
    import logging

    db_file = tmp_path / "legacy_missing_fk.db"
    eng = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE organizations (id VARCHAR PRIMARY KEY, name VARCHAR NOT NULL, created_at DATETIME)"))
        conn.execute(
            text(
                "CREATE TABLE users (id VARCHAR PRIMARY KEY, organization_id VARCHAR NOT NULL, "
                "username VARCHAR NOT NULL UNIQUE, name VARCHAR NOT NULL, role VARCHAR NOT NULL, "
                "password_hash TEXT NOT NULL, is_active BOOLEAN NOT NULL DEFAULT 1, "
                "created_at DATETIME, updated_at DATETIME, last_login_at DATETIME)"
            )
        )
        # Existing projects & scans tables ALREADY contain owner_id / created_by WITHOUT FK constraints!
        conn.execute(
            text(
                "CREATE TABLE projects (id VARCHAR PRIMARY KEY, organization_id VARCHAR NOT NULL, "
                "owner_id VARCHAR, name VARCHAR NOT NULL, repo_url VARCHAR, environment VARCHAR, "
                "criticality VARCHAR, created_at DATETIME)"
            )
        )
        conn.execute(text("CREATE INDEX idx_custom_legacy_proj_name ON projects (name)"))
        conn.execute(
            text(
                "CREATE TABLE scans (id VARCHAR PRIMARY KEY, project_id VARCHAR NOT NULL, created_by VARCHAR, "
                "status VARCHAR, input_format VARCHAR, input_ecosystem VARCHAR, source VARCHAR, sbom_hash VARCHAR, "
                "overall_score FLOAT, risk_level VARCHAR, confidence FLOAT, data_quality VARCHAR, policy_decision VARCHAR, "
                "total_components INTEGER, vulnerable_count INTEGER, suspicious_count INTEGER, outdated_count INTEGER, "
                "error_code VARCHAR, error_message TEXT, metrics_breakdown JSON, created_at DATETIME, completed_at DATETIME)"
            )
        )
        conn.execute(text("INSERT INTO organizations (id, name) VALUES ('org_default', 'Default Organization')"))
        conn.execute(
            text(
                "INSERT INTO users (id, organization_id, username, name, role, password_hash) "
                "VALUES ('usr_valid', 'org_default', 'valid@org.test', 'Valid Admin', 'admin', 'hash')"
            )
        )
        # Valid owner + dangling nullable owner
        conn.execute(
            text("INSERT INTO projects (id, organization_id, owner_id, name) VALUES ('prj_valid', 'org_default', 'usr_valid', 'ValidProj')")
        )
        conn.execute(
            text("INSERT INTO projects (id, organization_id, owner_id, name) VALUES ('prj_dangling', 'org_default', 'usr_ghost_999', 'DanglingOwnerProj')")
        )
        conn.execute(
            text("INSERT INTO scans (id, project_id, created_by, status) VALUES ('scn_1', 'prj_valid', 'usr_ghost_999', 'COMPLETED')")
        )

    # Confirm pre-migration schema lacks FK constraints on projects & scans
    with eng.connect() as conn:
        assert conn.execute(text("PRAGMA foreign_key_list('projects')")).fetchall() == []
        assert conn.execute(text("PRAGMA foreign_key_list('scans')")).fetchall() == []

    caplog.set_level(logging.WARNING)
    reconciled = db_base.init_db(eng)
    assert len(reconciled) == 2
    assert any("usr_ghost_999" in r.message for r in caplog.records)

    with eng.connect() as conn:
        # Both projects & the scan remain preserved; dangling nullable FKs set NULL cleanly
        assert conn.execute(text("SELECT COUNT(*) FROM projects")).scalar() == 2
        assert conn.execute(text("SELECT owner_id FROM projects WHERE id='prj_valid'")).scalar() == "usr_valid"
        assert conn.execute(text("SELECT owner_id FROM projects WHERE id='prj_dangling'")).scalar() is None
        assert conn.execute(text("SELECT created_by FROM scans WHERE id='scn_1'")).scalar() is None

        # Custom index preserved
        idx_names = [r[1] for r in conn.execute(text("PRAGMA index_list('projects')")).fetchall()]
        assert "idx_custom_legacy_proj_name" in idx_names

        # PRAGMA foreign_key_list proves REAL FK constraints exist after rebuild
        proj_fks = {(r[3], r[2], r[4], r[6]) for r in conn.execute(text("PRAGMA foreign_key_list('projects')")).fetchall()}
        assert ("owner_id", "users", "id", "SET NULL") in proj_fks
        assert ("organization_id", "organizations", "id", "CASCADE") in proj_fks

        scan_fks = {(r[3], r[2], r[4], r[6]) for r in conn.execute(text("PRAGMA foreign_key_list('scans')")).fetchall()}
        assert ("created_by", "users", "id", "SET NULL") in scan_fks
        assert ("project_id", "projects", "id", "CASCADE") in scan_fks

        assert conn.execute(text("PRAGMA foreign_key_check")).fetchall() == []
    eng.dispose()


def test_reproducible_seed_preserves_6_projects_and_305_audit_logs_and_sanitization(tmp_path):
    """Verify seed_data.json.gz is sanitized, reproduces 6 projects + 305 audit logs, and migrates legacy FK schemas."""
    # Verify repository seed archive contains zero personal or confidential leakage
    seed_gz = Path(__file__).resolve().parents[1] / "data" / "seed_data.json.gz"
    with gzip.open(seed_gz, "rt", encoding="utf-8") as f:
        seed_raw = f.read()
    for forbidden in (
        "KKIRAN",
        "kk149",
        "admin@sentinel.sec",
        "@gmail.com",
        "usr_sec_lead",
        "sk-secret-12345",
        "DB_PASSWORD=supersecret",
    ):
        assert forbidden.lower() not in seed_raw.lower(), f"Forbidden token in seed_data.json.gz: {forbidden}"

    # Verify legacy v1 schema migration preserves FK consistency
    db_file = tmp_path / "seed_verify.db"
    eng = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE organizations (id VARCHAR PRIMARY KEY, name VARCHAR NOT NULL, created_at DATETIME)"))
        conn.execute(
            text(
                "CREATE TABLE projects (id VARCHAR PRIMARY KEY, organization_id VARCHAR NOT NULL REFERENCES organizations(id), "
                "name VARCHAR NOT NULL, repo_url VARCHAR, environment VARCHAR, criticality VARCHAR, created_at DATETIME)"
            )
        )
        conn.execute(
            text(
                "CREATE TABLE scans (id VARCHAR PRIMARY KEY, project_id VARCHAR NOT NULL REFERENCES projects(id), "
                "status VARCHAR, input_format VARCHAR, input_ecosystem VARCHAR, source VARCHAR, sbom_hash VARCHAR, "
                "overall_score FLOAT, risk_level VARCHAR, confidence FLOAT, data_quality VARCHAR, policy_decision VARCHAR, "
                "total_components INTEGER, vulnerable_count INTEGER, suspicious_count INTEGER, outdated_count INTEGER, "
                "error_code VARCHAR, error_message TEXT, metrics_breakdown JSON, created_at DATETIME, completed_at DATETIME)"
            )
        )

    db_base.init_db(eng)
    LocalSess = sessionmaker(autocommit=False, autoflush=False, bind=eng)
    db = LocalSess()
    try:
        counts = seed_database(db, if_empty_only=True)
        assert counts["organizations"] == 1
        assert counts["projects"] == 6
        assert counts["audit_logs"] == 305
        assert counts["scans"] == 45
        assert db.query(Project).count() == 6
        assert db.query(AuditLog).count() == 305

        fk_violations = db.execute(text("PRAGMA foreign_key_check")).fetchall()
        assert fk_violations == []

        # Idempotent re-run
        rerun = seed_database(db, if_empty_only=True)
        assert rerun["projects"] == 0
        assert rerun["audit_logs"] == 0
    finally:
        db.close()
        eng.dispose()


def test_openapi_swagger_bearer_auth_scheme_and_me_endpoint(tmp_path):
    """Verify OpenAPI declares HTTPBearer + APIKeyHeader security schemes so Swagger UI propagates Authorization."""
    orig_engine = db_base.engine
    temp_db = tmp_path / "swagger_auth_check.db"
    temp_engine = create_engine(
        f"sqlite:///{temp_db.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 15},
    )
    db_base.engine = temp_engine
    db_base.SessionLocal.configure(bind=temp_engine)
    db_base.init_db(temp_engine)

    # Clear cached OpenAPI schema so current app routes/security schemes regenerate cleanly
    app.openapi_schema = None
    uname = f"swagger-user-{secrets.token_hex(6)}@test.local"
    pw = "SwaggerStrongPass#2026"

    try:
        limiter.reset()
        db = db_base.SessionLocal()
        try:
            org = repo.ensure_default_organization(db)
            user = repo.create_user(
                db=db,
                organization_id=org.id,
                username=uname,
                name="Swagger Verifier",
                role="analyst",
                password_hash=hash_password(pw),
            )
            raw_api_key = f"sck_{secrets.token_urlsafe(32)}"
            repo.create_api_key(
                db=db,
                organization_id=org.id,
                created_by=user.id,
                name="swagger-key",
                key_prefix=raw_api_key[:12],
                key_hash=hash_token(raw_api_key),
                role="analyst",
            )
        finally:
            db.close()

        local_client = TestClient(app)

        # 1. Inspect /openapi.json securitySchemes and /auth/me specification
        spec_res = local_client.get("/openapi.json")
        assert spec_res.status_code == 200
        spec = spec_res.json()

        schemes = spec.get("components", {}).get("securitySchemes", {})
        assert schemes.get("HTTPBearer", {}).get("type") == "http"
        assert schemes.get("HTTPBearer", {}).get("scheme") == "bearer"
        assert schemes.get("APIKeyHeader", {}).get("type") == "apiKey"
        assert schemes.get("APIKeyHeader", {}).get("in") == "header"
        assert schemes.get("APIKeyHeader", {}).get("name") == settings.API_KEY_HEADER

        # Ensure zero routes expose raw ignored 'authorization' or duplicate 'x-api-key' header parameters
        for path, path_item in spec.get("paths", {}).items():
            for method, op in path_item.items():
                if not isinstance(op, dict):
                    continue
                for param in op.get("parameters", []):
                    if param.get("in") == "header":
                        pname = (param.get("name") or "").lower()
                        assert pname not in ("authorization", "x-api-key"), (
                            f"Route {method.upper()} {path} exposes raw header param '{pname}' instead of Security scheme"
                        )

        me_op = spec["paths"]["/api/v1/auth/me"]["get"]
        assert me_op.get("security") == [{"HTTPBearer": []}, {"APIKeyHeader": []}]
        logout_op = spec["paths"]["/api/v1/auth/logout"]["post"]
        assert logout_op.get("security") == [{"HTTPBearer": []}, {"APIKeyHeader": []}]

        # 2. Swagger UI /docs is served in test/dev with persistAuthorization enabled
        docs_res = local_client.get("/docs")
        assert docs_res.status_code == 200
        assert "SwaggerUIBundle" in docs_res.text
        assert '"persistAuthorization": true' in docs_res.text

        # 3. Missing/invalid/malformed auth returns 401; valid Bearer & API Key return 200
        assert local_client.get("/api/v1/auth/me").status_code == 401
        assert local_client.get("/api/v1/auth/me", headers={"Authorization": "Basic dXNlcjpwYXNz"}).status_code == 401
        assert local_client.get("/api/v1/auth/me", headers={"Authorization": "Bearer "}).status_code == 401

        login_res = local_client.post("/api/v1/auth/login", json={"username": uname, "password": pw})
        assert login_res.status_code == 200
        token = login_res.json()["access_token"]

        me_bearer = local_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me_bearer.status_code == 200
        assert me_bearer.json()["username"] == uname

        me_apikey = local_client.get("/api/v1/auth/me", headers={"X-API-Key": raw_api_key})
        assert me_apikey.status_code == 200
        assert me_apikey.json()["username"] == "apikey:swagger-key"

        # Logout with Authorization Bearer revokes the token
        assert local_client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"}).status_code == 200
        assert local_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    finally:
        limiter.reset()
        temp_engine.dispose()
        db_base.engine = orig_engine
        db_base.SessionLocal.configure(bind=orig_engine)
