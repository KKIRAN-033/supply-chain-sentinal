"""Pytest configuration for isolated test execution.

Ensures all tests run in an isolated test database (test_runner.db) and
isolated JSON fallback directory so production files are never modified.
"""
import os
import secrets
import shutil
from datetime import timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.security import hash_password, hash_token, utc_now
from app.db import base
from app.db import repositories as repo

TEST_DB_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "test_runner.db"))
TEST_DB_URL = f"sqlite:///{TEST_DB_PATH}"
TEST_FALLBACK_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "test_json_fallback"))


@pytest.fixture(scope="session", autouse=True)
def isolated_test_database():
    """Setup isolated test database & fallback dir for entire test session."""
    orig_db_url = settings.DATABASE_URL
    orig_engine = base.engine
    orig_session_local = base.SessionLocal
    orig_fallback = settings.JSON_FALLBACK_DIR

    os.makedirs(os.path.dirname(TEST_DB_PATH), exist_ok=True)
    for ext in ("", "-wal", "-shm"):
        fpath = f"{TEST_DB_PATH}{ext}"
        if os.path.exists(fpath):
            try:
                os.remove(fpath)
            except Exception:
                pass
    if os.path.exists(TEST_FALLBACK_DIR):
        shutil.rmtree(TEST_FALLBACK_DIR, ignore_errors=True)
    os.makedirs(TEST_FALLBACK_DIR, exist_ok=True)

    settings.DATABASE_URL = TEST_DB_URL
    settings.JSON_FALLBACK_DIR = TEST_FALLBACK_DIR
    test_engine = create_engine(
        TEST_DB_URL,
        connect_args={"check_same_thread": False, "timeout": 15},
    )
    base.engine = test_engine
    orig_session_local.configure(bind=test_engine)
    base.SessionLocal = orig_session_local

    base.init_db(test_engine)
    db = base.SessionLocal()
    try:
        repo.ensure_default_organization(db)
    finally:
        db.close()

    yield

    test_engine.dispose()
    orig_session_local.configure(bind=orig_engine)
    base.engine = orig_engine
    base.SessionLocal = orig_session_local
    settings.DATABASE_URL = orig_db_url
    settings.JSON_FALLBACK_DIR = orig_fallback

    for ext in ("", "-wal", "-shm"):
        fpath = f"{TEST_DB_PATH}{ext}"
        if os.path.exists(fpath):
            try:
                os.remove(fpath)
            except Exception:
                pass
    if os.path.exists(TEST_FALLBACK_DIR):
        shutil.rmtree(TEST_FALLBACK_DIR, ignore_errors=True)


def create_user_and_headers(
    username: str,
    role: str = "admin",
    org_id: str = "org_default",
    org_name: str = "Default Organization",
    password: str = "TestStrongPass#2026",
) -> dict[str, str]:
    """Create (or reuse) a test user in isolated DB and return Authorization header."""
    db = base.SessionLocal()
    try:
        if not repo.get_organization(db, org_id):
            repo.create_organization(db, org_name, org_id=org_id)
        user = repo.get_user_by_username(db, username)
        if not user:
            user = repo.create_user(
                db=db,
                organization_id=org_id,
                username=username,
                name=f"Test {role.title()}",
                role=role,
                password_hash=hash_password(password),
            )
        token = f"sct_{secrets.token_urlsafe(32)}"
        repo.create_user_session(
            db=db,
            user_id=user.id,
            token_hash=hash_token(token),
            expires_at=utc_now() + timedelta(hours=1),
            ip_address="127.0.0.1",
            user_agent="pytest",
        )
        return {"Authorization": f"Bearer {token}"}
    finally:
        db.close()


@pytest.fixture
def admin_headers() -> dict[str, str]:
    return create_user_and_headers("fixture-admin@test.local", role="admin", org_id="org_default")


@pytest.fixture
def analyst_headers() -> dict[str, str]:
    return create_user_and_headers("fixture-analyst@test.local", role="analyst", org_id="org_default")


@pytest.fixture
def viewer_headers() -> dict[str, str]:
    return create_user_and_headers("fixture-viewer@test.local", role="viewer", org_id="org_default")
