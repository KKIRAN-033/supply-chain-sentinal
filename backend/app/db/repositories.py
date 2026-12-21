"""Repository abstraction layer.

Business logic uses these functions instead of raw SQLAlchemy queries.
Supports SQLite and PostgreSQL cleanly, plus emergency JSON fallback on DB errors.
"""
import hashlib
import json
import logging
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import and_, func, or_, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import generate_id, sanitize_filename, utc_now
from app.db.models import (
    ApiKey,
    AuditLog,
    BootstrapRecord,
    Component,
    Dependency,
    Finding,
    IntelligenceSourceState,
    IntelligenceSyncHistory,
    IntelligenceTargetedCheck,
    LoginAttempt,
    Organization,
    Policy,
    Project,
    RiskHistory,
    Scan,
    ScanJob,
    User,
    UserSession,
    VulnerabilityAdvisory,
)

logger = logging.getLogger(__name__)


def _safe_fallback_path(collection: str, record_id: str) -> str:
    safe_coll = sanitize_filename(collection)
    safe_id = sanitize_filename(record_id)
    coll_dir = os.path.realpath(os.path.join(settings.JSON_FALLBACK_DIR, safe_coll))
    os.makedirs(coll_dir, exist_ok=True)
    target = os.path.realpath(os.path.join(coll_dir, f"{safe_id}.json"))
    if os.path.commonpath([coll_dir, target]) != coll_dir:
        raise ValueError("Invalid fallback record path")
    return target


def _json_fallback_enabled() -> bool:
    """Disable divergent local JSON fallback in production (ISS-39)."""
    return (settings.ENVIRONMENT or "").lower() != "production"


def _json_fallback_save(collection: str, record_id: str, data: dict):
    """Emergency JSON persistence when database is unavailable (disabled in production)."""
    if not _json_fallback_enabled():
        raise RuntimeError(f"Database persistence failed in production for {collection}/{record_id}; local JSON fallback is disabled.")
    try:
        path = _safe_fallback_path(collection, record_id)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)
        logger.warning(f"JSON fallback write: {collection}/{record_id}")
    except Exception as e:
        logger.error("JSON fallback also failed (%s)", type(e).__name__)


def _json_fallback_read(collection: str, record_id: str) -> Optional[dict]:
    """Read record from emergency JSON persistence when DB read fails (disabled in production)."""
    if not _json_fallback_enabled():
        return None
    try:
        path = _safe_fallback_path(collection, record_id)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception as e:
        logger.error("JSON fallback read failed for %s/%s (%s)", collection, record_id, type(e).__name__)
    return None


def _json_fallback_list(collection: str) -> list[dict]:
    """List records from emergency JSON persistence collection (disabled in production)."""
    if not _json_fallback_enabled():
        return []
    results = []
    try:
        safe_coll = sanitize_filename(collection)
        coll_dir = os.path.join(settings.JSON_FALLBACK_DIR, safe_coll)
        if os.path.exists(coll_dir):
            for fname in os.listdir(coll_dir):
                if fname.endswith(".json"):
                    fpath = os.path.join(coll_dir, fname)
                    with open(fpath, "r", encoding="utf-8") as f:
                        results.append(json.load(f))
    except Exception as e:
        logger.error("JSON fallback list failed for %s (%s)", collection, type(e).__name__)
    return results


# ---------- Organization ----------

def create_organization(db: Session, name: str, org_id: Optional[str] = None) -> Organization:
    org = Organization(id=org_id or generate_id("org"), name=name)
    db.add(org)
    db.commit()
    db.refresh(org)
    _audit(db, org.id, None, "organization_created", "organization", org.id)
    return org


def get_organization(db: Session, org_id: str) -> Optional[Organization]:
    return db.query(Organization).filter(Organization.id == org_id).first()


def ensure_default_organization(db: Session) -> Organization:
    org = get_organization(db, "org_default")
    if org:
        return org
    try:
        return create_organization(db, "Default Organization", org_id="org_default")
    except IntegrityError:
        db.rollback()
        existing = get_organization(db, "org_default")
        if existing:
            return existing
        raise


# ---------- Users, Sessions, API Keys, Login Attempts ----------

def count_users(db: Session) -> int:
    return db.query(User.id).count()


def bootstrap_create_initial_admin(
    db: Session,
    organization_id: str,
    username: str,
    name: str,
    password_hash: str,
    provisioned_via: str,
) -> Optional[User]:
    """Atomically provision the single initial admin user, safe under concurrent callers."""
    ensure_default_organization(db)
    # Close any implicit read snapshot so SQLite BEGIN IMMEDIATE acquires write lock cleanly
    db.commit()
    try:
        if db.bind is not None and db.bind.dialect.name == "sqlite":
            db.execute(text("BEGIN IMMEDIATE"))

        if count_users(db) > 0 or db.query(BootstrapRecord).filter(BootstrapRecord.key == "initial_admin").first():
            db.rollback()
            return None

        user = User(
            id=generate_id("usr"),
            organization_id=organization_id,
            username=username.strip().lower(),
            name=name.strip(),
            role="admin",
            password_hash=password_hash,
            is_active=True,
        )
        db.add(user)
        db.flush()

        db.add(
            BootstrapRecord(
                key="initial_admin",
                admin_user_id=user.id,
                provisioned_via=provisioned_via,
            )
        )
        db.commit()
        db.refresh(user)
        return user
    except IntegrityError:
        db.rollback()
        return None
    except Exception:
        db.rollback()
        raise


def get_user_by_id(db: Session, user_id: str) -> Optional[User]:
    return db.query(User).filter(User.id == user_id).first()


def get_user_by_username(db: Session, username: str) -> Optional[User]:
    clean = (username or "").strip().lower()
    if not clean:
        return None
    return db.query(User).filter(User.username == clean).first()


def list_users(db: Session, organization_id: Optional[str] = None) -> list[User]:
    q = db.query(User)
    if organization_id:
        q = q.filter(User.organization_id == organization_id)
    return q.order_by(User.created_at.asc()).all()


def create_user(
    db: Session,
    organization_id: str,
    username: str,
    name: str,
    role: str,
    password_hash: str,
    user_id: Optional[str] = None,
    is_active: bool = True,
) -> User:
    user = User(
        id=user_id or generate_id("usr"),
        organization_id=organization_id,
        username=username.strip().lower(),
        name=name.strip(),
        role=role.strip().lower(),
        password_hash=password_hash,
        is_active=is_active,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def update_user(db: Session, user: User, **kwargs) -> User:
    for key, value in kwargs.items():
        if hasattr(user, key):
            setattr(user, key, value)
    user.updated_at = utc_now()
    db.commit()
    db.refresh(user)
    return user


def create_user_session(
    db: Session,
    user_id: str,
    token_hash: str,
    expires_at: datetime,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> UserSession:
    session = UserSession(
        id=generate_id("ses"),
        user_id=user_id,
        token_hash=token_hash,
        ip_address=ip_address,
        user_agent=(user_agent or "")[:255] or None,
        expires_at=expires_at,
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return session


def get_active_session_by_token_hash(db: Session, token_hash: str) -> Optional[UserSession]:
    return (
        db.query(UserSession)
        .filter(
            UserSession.token_hash == token_hash,
            UserSession.revoked_at.is_(None),
        )
        .first()
    )


def revoke_session_by_token_hash(db: Session, token_hash: str) -> bool:
    session = (
        db.query(UserSession)
        .filter(
            UserSession.token_hash == token_hash,
            UserSession.revoked_at.is_(None),
        )
        .first()
    )
    if not session:
        return False
    session.revoked_at = utc_now()
    db.commit()
    return True


def revoke_all_user_sessions(db: Session, user_id: str) -> int:
    now = utc_now()
    rows = (
        db.query(UserSession)
        .filter(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .all()
    )
    for row in rows:
        row.revoked_at = now
    db.commit()
    return len(rows)


def record_login_attempt(
    db: Session,
    ip_address: str,
    username: Optional[str],
    succeeded: bool,
) -> None:
    attempt = LoginAttempt(
        id=generate_id("att"),
        ip_address=ip_address or "unknown",
        username=(username or "").strip().lower() or None,
        succeeded=succeeded,
    )
    db.add(attempt)
    db.commit()


def count_recent_failed_logins(
    db: Session,
    ip_address: str,
    window_seconds: int = 60,
    username: Optional[str] = None,
) -> int:
    cutoff = utc_now() - timedelta(seconds=window_seconds)
    # Strip tzinfo if SQLite stored naive datetime
    cutoff_naive = cutoff.replace(tzinfo=None)
    q = db.query(LoginAttempt.id).filter(
        LoginAttempt.ip_address == ip_address,
        LoginAttempt.succeeded.is_(False),
        LoginAttempt.created_at >= cutoff_naive,
    )
    if username is not None:
        q = q.filter(LoginAttempt.username == username.strip().lower())
    return q.count()


def count_recent_failed_logins_for_username(
    db: Session,
    username: str,
    window_seconds: int = 60,
) -> int:
    cutoff_naive = (utc_now() - timedelta(seconds=window_seconds)).replace(tzinfo=None)
    clean_user = (username or "").strip().lower()
    if not clean_user:
        return 0
    return (
        db.query(LoginAttempt.id)
        .filter(
            LoginAttempt.username == clean_user,
            LoginAttempt.succeeded.is_(False),
            LoginAttempt.created_at >= cutoff_naive,
        )
        .count()
    )


def clear_failed_logins(db: Session, ip_address: str, username: Optional[str] = None) -> None:
    """Clear recent failures ONLY for the authenticated (ip, username) pair (prevents self-reset bypass)."""
    q = db.query(LoginAttempt).filter(
        LoginAttempt.ip_address == ip_address,
        LoginAttempt.succeeded.is_(False),
    )
    if username is not None:
        q = q.filter(LoginAttempt.username == username.strip().lower())
    q.delete(synchronize_session=False)
    db.commit()


def create_api_key(
    db: Session,
    organization_id: str,
    created_by: Optional[str],
    name: str,
    key_prefix: str,
    key_hash: str,
    role: str = "analyst",
    expires_at: Optional[datetime] = None,
) -> ApiKey:
    key = ApiKey(
        id=generate_id("key"),
        organization_id=organization_id,
        created_by=created_by,
        name=name.strip(),
        key_prefix=key_prefix,
        key_hash=key_hash,
        role=role.strip().lower(),
        expires_at=expires_at,
    )
    db.add(key)
    db.commit()
    db.refresh(key)
    return key


def get_active_api_key_by_hash(db: Session, key_hash: str) -> Optional[ApiKey]:
    return (
        db.query(ApiKey)
        .filter(
            ApiKey.key_hash == key_hash,
            ApiKey.is_active.is_(True),
            ApiKey.revoked_at.is_(None),
        )
        .first()
    )


def list_api_keys(db: Session, organization_id: str) -> list[ApiKey]:
    return (
        db.query(ApiKey)
        .filter(ApiKey.organization_id == organization_id)
        .order_by(ApiKey.created_at.desc())
        .all()
    )


def revoke_api_key(db: Session, key_id: str, organization_id: str) -> bool:
    key = (
        db.query(ApiKey)
        .filter(ApiKey.id == key_id, ApiKey.organization_id == organization_id)
        .first()
    )
    if not key:
        return False
    key.is_active = False
    key.revoked_at = utc_now()
    db.commit()
    return True


# ---------- Project ----------

def create_project(
    db: Session,
    org_id: str,
    name: str,
    repo_url: str = None,
    environment: str = "production",
    criticality: str = "medium",
    owner_id: Optional[str] = None,
) -> Project:
    project = Project(
        id=generate_id("prj"),
        organization_id=org_id,
        owner_id=owner_id,
        name=name,
        repo_url=repo_url,
        environment=environment,
        criticality=criticality,
    )
    try:
        db.add(project)
        db.commit()
        db.refresh(project)
    except Exception as e:
        db.rollback()
        logger.error(f"DB error creating project: {e}")
        _json_fallback_save(
            "projects",
            project.id,
            {
                "id": project.id,
                "organization_id": org_id,
                "owner_id": owner_id,
                "name": name,
                "repo_url": repo_url,
                "environment": environment,
                "criticality": criticality,
                "created_at": str(project.created_at or utc_now()),
            },
        )
    _audit(db, org_id, owner_id, "project_created", "project", project.id)
    return project


def get_project(db: Session, project_id: str) -> Optional[Project]:
    try:
        proj = db.query(Project).filter(Project.id == project_id).first()
        if proj:
            return proj
    except Exception as e:
        logger.warning(f"DB error in get_project({project_id}): {e}")
    data = _json_fallback_read("projects", project_id)
    if data:
        return Project(**{k: v for k, v in data.items() if hasattr(Project, k)})
    return None


def list_projects(
    db: Session,
    org_id: str = None,
    archived: Optional[bool] = False,
) -> list[Project]:
    """List projects scoped to organization. Defaults to active (non-archived) projects only."""
    try:
        q = db.query(Project)
        if org_id:
            q = q.filter(Project.organization_id == org_id)
        if archived is False:
            q = q.filter(Project.archived_at.is_(None))
        elif archived is True:
            q = q.filter(Project.archived_at.isnot(None)).order_by(Project.archived_at.desc(), Project.created_at.desc())
            return q.all()
        return q.order_by(Project.created_at.desc()).all()
    except Exception as e:
        logger.warning(f"DB error listing projects: {e}")
    items = _json_fallback_list("projects")
    if org_id:
        items = [i for i in items if i.get("organization_id") == org_id]
    if archived is False:
        items = [i for i in items if not i.get("archived_at")]
    elif archived is True:
        items = [i for i in items if i.get("archived_at")]
    return [Project(**{k: v for k, v in item.items() if hasattr(Project, k)}) for item in items]


_UPDATABLE_PROJECT_FIELDS = frozenset({"name", "repo_url", "environment", "criticality"})


def update_project(
    db: Session,
    project: Project,
    *,
    updates: dict,
    actor_user_id: Optional[str] = None,
) -> Optional[Project]:
    """Atomically update allowed fields on an active project and record an audit event."""
    invalid_keys = set(updates.keys()) - _UPDATABLE_PROJECT_FIELDS
    if invalid_keys:
        raise ValueError(f"Unsupported project update fields: {sorted(invalid_keys)}")
    if not updates:
        return project

    column_values = {getattr(Project, k): v for k, v in updates.items()}
    updated = (
        db.query(Project)
        .filter(Project.id == project.id, Project.archived_at.is_(None))
        .update(column_values, synchronize_session=False)
    )
    if updated != 1:
        db.rollback()
        return None
    db.commit()
    db.expire(project)
    refreshed = db.query(Project).filter(Project.id == project.id).first()
    _audit(
        db,
        refreshed.organization_id,
        actor_user_id,
        "project_updated",
        "project",
        refreshed.id,
        details={
            "project_id": refreshed.id,
            "updated_fields": sorted(updates.keys()),
            "updated_by": actor_user_id,
            "updated_at": utc_now().isoformat(),
        },
    )
    return refreshed


def archive_project(
    db: Session,
    project: Project,
    *,
    actor_user_id: Optional[str] = None,
) -> Optional[Project]:
    """Soft-archive a project atomically while preserving all related scan and policy data."""
    now_naive = _naive_utc_now()
    updated = (
        db.query(Project)
        .filter(Project.id == project.id, Project.archived_at.is_(None))
        .update({Project.archived_at: now_naive}, synchronize_session=False)
    )
    if updated != 1:
        db.rollback()
        return None
    db.commit()
    db.expire(project)
    refreshed = db.query(Project).filter(Project.id == project.id).first()
    _audit(
        db,
        refreshed.organization_id,
        actor_user_id,
        "project_archived",
        "project",
        refreshed.id,
        details={
            "project_id": refreshed.id,
            "archived_by": actor_user_id,
            "archived_at": utc_now().isoformat(),
        },
    )
    return refreshed


def restore_project(
    db: Session,
    project: Project,
    *,
    actor_user_id: Optional[str] = None,
) -> Optional[Project]:
    """Restore an archived project atomically by clearing archived_at."""
    updated = (
        db.query(Project)
        .filter(Project.id == project.id, Project.archived_at.isnot(None))
        .update({Project.archived_at: None}, synchronize_session=False)
    )
    if updated != 1:
        db.rollback()
        return None
    db.commit()
    db.expire(project)
    refreshed = db.query(Project).filter(Project.id == project.id).first()
    _audit(
        db,
        refreshed.organization_id,
        actor_user_id,
        "project_restored",
        "project",
        refreshed.id,
        details={
            "project_id": refreshed.id,
            "restored_by": actor_user_id,
            "restored_at": utc_now().isoformat(),
        },
    )
    return refreshed


# ---------- Scan ----------

def create_scan(
    db: Session,
    project_id: str,
    input_format: str = None,
    ecosystem: str = None,
    source: str = "upload",
    sbom_hash: str = None,
    created_by: Optional[str] = None,
    provenance: Optional[dict] = None,
) -> Scan:
    scan = Scan(
        id=generate_id("scn"),
        project_id=project_id,
        created_by=created_by,
        input_format=input_format,
        input_ecosystem=ecosystem,
        source=source,
        sbom_hash=sbom_hash,
        provenance=provenance,
    )
    try:
        db.add(scan)
        db.commit()
        db.refresh(scan)
    except Exception as e:
        db.rollback()
        logger.error(f"DB error creating scan: {e}")
        scan.id = scan.id or generate_id("scn")
        _json_fallback_save(
            "scans",
            scan.id,
            {
                "id": scan.id,
                "project_id": project_id,
                "created_by": created_by,
                "status": "PENDING",
                "source": source,
                "sbom_hash": sbom_hash,
                "input_format": input_format,
            },
        )
    proj = get_project(db, project_id)
    _audit(
        db,
        proj.organization_id if proj else None,
        created_by,
        "scan_created",
        "scan",
        scan.id,
        {"project_id": project_id},
    )
    return scan


def update_scan(
    db: Session,
    scan_id: str,
    lease: Optional["ScanLease"] = None,
    **kwargs,
) -> Optional[Scan]:
    try:
        _acquire_fenced_job_lock(db, lease, scan_id=scan_id)
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            for key, value in kwargs.items():
                if hasattr(scan, key):
                    setattr(scan, key, value)
            db.commit()
            db.refresh(scan)
            return scan
        if lease is not None:
            db.rollback()
            return None
    except (StaleLeaseError, ValueError):
        db.rollback()
        raise
    except Exception as e:
        try:
            db.rollback()
        except Exception:
            pass
        if lease is not None:
            logger.error(f"Fenced DB error updating scan {scan_id}: {e}")
            raise
        logger.error(f"DB error updating scan {scan_id}: {e}")
        # Write to emergency JSON fallback only on unleased DB failure
        existing_fb = _json_fallback_read("scans", scan_id) or {"id": scan_id}
        existing_fb.update(kwargs)
        _json_fallback_save("scans", scan_id, existing_fb)

    data = _json_fallback_read("scans", scan_id)
    if data:
        return Scan(**{k: v for k, v in data.items() if hasattr(Scan, k)})
    return None


def get_scan(db: Session, scan_id: str) -> Optional[Scan]:
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            return scan
    except Exception as e:
        logger.warning(f"DB error in get_scan({scan_id}): {e}")
    data = _json_fallback_read("scans", scan_id)
    if data:
        return Scan(**{k: v for k, v in data.items() if hasattr(Scan, k)})
    return None


def list_scans(db: Session, project_id: str) -> list[Scan]:
    try:
        return (
            db.query(Scan)
            .filter(Scan.project_id == project_id)
            .order_by(Scan.created_at.desc(), Scan.id.desc())
            .all()
        )
    except Exception as e:
        logger.warning(f"DB error listing scans for project {project_id}: {e}")
    items = _json_fallback_list("scans")
    matched = [
        Scan(**{k: v for k, v in item.items() if hasattr(Scan, k)})
        for item in items
        if item.get("project_id") == project_id
    ]
    matched.sort(key=lambda s: str(getattr(s, "created_at", "") or ""), reverse=True)
    return matched


get_scans_by_project = list_scans


# ---------- Durable Scan Jobs & Transactional Fencing ----------

class StaleLeaseError(RuntimeError):
    """Raised when a stale worker attempts to write after losing its job lease."""


def _validate_non_empty_str(value: str, field_name: str) -> str:
    """Validate that a required identifier parameter is a non-empty, non-whitespace string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value


def _validate_worker_id(worker_id: str) -> str:
    """Validate mandatory worker identity."""
    return _validate_non_empty_str(worker_id, "worker_id")


def _validate_lease_generation(lease_generation: int) -> int:
    """Validate mandatory positive integer lease generation."""
    if isinstance(lease_generation, bool) or not isinstance(lease_generation, int) or lease_generation < 1:
        raise ValueError("lease_generation must be a positive integer")
    return lease_generation


def _validate_worker_ownership(worker_id: str, lease_generation: int) -> tuple[str, int]:
    """Validate mandatory worker identity and positive lease generation together."""
    return _validate_worker_id(worker_id), _validate_lease_generation(lease_generation)


@dataclass(frozen=True)
class ScanLease:
    """Primitive worker lease token verified at every DB transaction boundary."""
    job_id: str
    scan_id: str
    worker_id: str
    lease_generation: int
    lease_seconds: Optional[int] = None

    def __post_init__(self) -> None:
        _validate_non_empty_str(self.job_id, "ScanLease.job_id")
        _validate_non_empty_str(self.scan_id, "ScanLease.scan_id")
        _validate_worker_ownership(self.worker_id, self.lease_generation)


def _resolve_lease_seconds(lease_seconds: Optional[int] = None) -> int:
    """Return configured positive lease TTL in seconds."""
    if lease_seconds is not None:
        return max(1, int(lease_seconds))
    return max(1, int(settings.SCAN_JOB_LEASE_SECONDS))


def _active_lease_cutoff(lease_seconds: Optional[int] = None) -> tuple[datetime, datetime]:
    """Return (now, cutoff) in naive UTC for atomic SQLite/PostgreSQL lease checks."""
    now = _naive_utc_now()
    return now, now - timedelta(seconds=_resolve_lease_seconds(lease_seconds))


def _active_lease_filters(
    *,
    worker_id: str,
    lease_generation: int,
    cutoff: datetime,
) -> list:
    """Build atomic SQL predicates requiring RUNNING state, exact owner, generation, and unexpired lease."""
    valid_worker_id, valid_generation = _validate_worker_ownership(worker_id, lease_generation)
    if not isinstance(cutoff, datetime):
        raise ValueError("cutoff must be a datetime")
    return [
        ScanJob.status == "RUNNING",
        ScanJob.locked_by == valid_worker_id,
        ScanJob.lease_generation == valid_generation,
        ScanJob.locked_at.isnot(None),
        ScanJob.locked_at > cutoff,
    ]


def _deterministic_id(prefix: str, *parts: Optional[str]) -> str:
    joined = "|".join(str(p or "") for p in parts)
    digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}_{digest}"


def _acquire_fenced_job_lock(
    db: Session,
    lease: Optional[ScanLease],
    scan_id: Optional[str] = None,
) -> None:
    """Assert active, unexpired RUNNING lease inside the current DB transaction.

    Executing an atomic conditional UPDATE on scan_jobs acquires the row/database
    write lock at the start of the transaction without extending locked_at, so
    expired leases, concurrent lease recovery, or stale writers are serialized and
    rejected with StaleLeaseError.

    If a scan is governed by a ScanJob row, mutations without a ScanLease are
    likewise rejected fail-closed.
    """
    if lease is None:
        if scan_id is not None:
            has_job = db.query(ScanJob.id).filter(ScanJob.scan_id == scan_id).first() is not None
            if has_job:
                raise StaleLeaseError(f"Scan {scan_id} is worker-owned and requires an active ScanLease")
        return
    if not isinstance(lease, ScanLease):
        raise ValueError("lease must be a ScanLease instance")
    _validate_worker_ownership(lease.worker_id, lease.lease_generation)
    if scan_id is not None and lease.scan_id != scan_id:
        raise StaleLeaseError(f"ScanLease scan_id mismatch: expected {scan_id}, got {lease.scan_id}")
    now, cutoff = _active_lease_cutoff(lease.lease_seconds)
    touched = (
        db.query(ScanJob)
        .filter(
            ScanJob.id == lease.job_id,
            ScanJob.scan_id == lease.scan_id,
            *_active_lease_filters(
                worker_id=lease.worker_id,
                lease_generation=lease.lease_generation,
                cutoff=cutoff,
            ),
        )
        .update({ScanJob.updated_at: now}, synchronize_session=False)
    )
    if touched != 1:
        raise StaleLeaseError(
            f"Worker '{lease.worker_id}' lost or expired lease (gen={lease.lease_generation}) for scan {lease.scan_id}"
        )


def create_scan_job(
    db: Session,
    scan_id: str,
    project_id: str,
    raw_content: str,
    max_attempts: int = 3,
) -> ScanJob:
    job = ScanJob(
        id=generate_id("job"),
        scan_id=scan_id,
        project_id=project_id,
        status="QUEUED",
        raw_content=raw_content,
        attempts=0,
        max_attempts=max_attempts,
        lease_generation=0,
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


def create_scan_with_job(
    db: Session,
    project_id: str,
    raw_content: str,
    *,
    input_format: str = None,
    ecosystem: str = None,
    source: str = "upload",
    sbom_hash: str = None,
    created_by: Optional[str] = None,
    provenance: Optional[dict] = None,
    max_attempts: int = 3,
    org_id: Optional[str] = None,
    audit_action: str = "scan_started",
    audit_details: Optional[dict] = None,
) -> tuple[Scan, ScanJob]:
    """Atomically persist Scan, ScanJob, and AuditLog in a single DB transaction (P0-03)."""
    scan = Scan(
        id=generate_id("scn"),
        project_id=project_id,
        created_by=created_by,
        input_format=input_format,
        input_ecosystem=ecosystem,
        source=source,
        sbom_hash=sbom_hash,
        provenance=provenance,
    )
    job = ScanJob(
        id=generate_id("job"),
        scan_id=scan.id,
        project_id=project_id,
        status="QUEUED",
        raw_content=raw_content,
        attempts=0,
        max_attempts=max_attempts,
        lease_generation=0,
    )
    audit_entry = None
    if audit_action:
        audit_entry = AuditLog(
            id=generate_id("aud"),
            organization_id=org_id,
            user_id=created_by,
            action=audit_action,
            resource_type="scan",
            resource_id=scan.id,
            details=audit_details or {
                "project_id": project_id,
                "input_type": input_format or "auto",
                "sbom_hash": sbom_hash,
            },
        )
    try:
        db.add(scan)
        db.flush()
        db.add(job)
        if audit_entry is not None:
            db.add(audit_entry)
        db.commit()
        db.refresh(scan)
        db.refresh(job)
        return scan, job
    except Exception:
        db.rollback()
        raise


def get_scan_job_by_scan_id(db: Session, scan_id: str) -> Optional[ScanJob]:
    return db.query(ScanJob).filter(ScanJob.scan_id == scan_id).first()


def _naive_utc_now() -> datetime:
    return utc_now().replace(tzinfo=None)


def claim_scan_job(db: Session, job_id: str, worker_id: str) -> Optional[ScanJob]:
    """Atomically transition a QUEUED job to RUNNING and increment its monotonic lease_generation."""
    _validate_non_empty_str(job_id, "job_id")
    valid_worker_id = _validate_worker_id(worker_id)
    now = _naive_utc_now()
    updated = (
        db.query(ScanJob)
        .filter(
            ScanJob.id == job_id,
            ScanJob.status == "QUEUED",
            ScanJob.attempts < ScanJob.max_attempts,
        )
        .update(
            {
                ScanJob.status: "RUNNING",
                ScanJob.locked_by: valid_worker_id,
                ScanJob.locked_at: now,
                ScanJob.attempts: ScanJob.attempts + 1,
                ScanJob.lease_generation: ScanJob.lease_generation + 1,
                ScanJob.updated_at: now,
            },
            synchronize_session=False,
        )
    )
    db.commit()
    if updated != 1:
        return None
    return db.query(ScanJob).filter(ScanJob.id == job_id).first()


def renew_scan_job_lease(
    db: Session,
    job_id: str,
    worker_id: str,
    lease_generation: int,
    lease_seconds: Optional[int] = None,
) -> bool:
    """Renew an active unexpired RUNNING job lease; requires exact worker_id and positive lease_generation."""
    _validate_non_empty_str(job_id, "job_id")
    valid_worker_id, valid_generation = _validate_worker_ownership(worker_id, lease_generation)
    now, cutoff = _active_lease_cutoff(lease_seconds)
    filters = [
        ScanJob.id == job_id,
        *_active_lease_filters(
            worker_id=valid_worker_id,
            lease_generation=valid_generation,
            cutoff=cutoff,
        ),
    ]
    updated = (
        db.query(ScanJob)
        .filter(*filters)
        .update(
            {
                ScanJob.locked_at: now,
                ScanJob.updated_at: now,
            },
            synchronize_session=False,
        )
    )
    if updated != 1:
        db.rollback()
        return False
    db.commit()
    return True


def verify_scan_job_owner(
    db: Session,
    scan_id: str,
    worker_id: str,
    lease_generation: int,
    lease_seconds: Optional[int] = None,
) -> bool:
    """Verify worker_id and lease_generation hold an active, unexpired RUNNING lease for scan_id."""
    _validate_non_empty_str(scan_id, "scan_id")
    valid_worker_id, valid_generation = _validate_worker_ownership(worker_id, lease_generation)
    _, cutoff = _active_lease_cutoff(lease_seconds)
    filters = [
        ScanJob.scan_id == scan_id,
        *_active_lease_filters(
            worker_id=valid_worker_id,
            lease_generation=valid_generation,
            cutoff=cutoff,
        ),
    ]
    row = db.query(ScanJob.id).filter(*filters).first()
    return row is not None


def list_queued_scan_jobs(db: Session, limit: int = 10) -> list[ScanJob]:
    return (
        db.query(ScanJob)
        .filter(ScanJob.status == "QUEUED", ScanJob.attempts < ScanJob.max_attempts)
        .order_by(ScanJob.created_at.asc())
        .limit(limit)
        .all()
    )


def complete_scan_job(
    db: Session,
    scan_id: str,
    worker_id: str,
    lease_generation: int,
    retain_raw_sbom: bool = False,
    lease_seconds: Optional[int] = None,
) -> bool:
    """Mark job COMPLETED atomically iff RUNNING, unexpired, and owned by exact (worker_id, lease_generation)."""
    _validate_non_empty_str(scan_id, "scan_id")
    valid_worker_id, valid_generation = _validate_worker_ownership(worker_id, lease_generation)
    now, cutoff = _active_lease_cutoff(lease_seconds)
    filters = [
        ScanJob.scan_id == scan_id,
        *_active_lease_filters(
            worker_id=valid_worker_id,
            lease_generation=valid_generation,
            cutoff=cutoff,
        ),
    ]
    values = {
        ScanJob.status: "COMPLETED",
        ScanJob.locked_by: None,
        ScanJob.locked_at: None,
        ScanJob.updated_at: now,
    }
    if not retain_raw_sbom:
        values[ScanJob.raw_content] = ""
    updated = db.query(ScanJob).filter(*filters).update(values, synchronize_session=False)
    if updated != 1:
        db.rollback()
        return False
    if not retain_raw_sbom:
        db.query(Scan).filter(Scan.id == scan_id).update(
            {Scan.raw_content_deleted: True},
            synchronize_session=False,
        )
    db.commit()
    return True


def fail_scan_job(
    db: Session,
    scan_id: str,
    error_message: str,
    worker_id: str,
    lease_generation: int,
    retain_raw_sbom: bool = False,
    lease_seconds: Optional[int] = None,
) -> bool:
    """Mark job FAILED atomically iff RUNNING, unexpired, and owned by exact (worker_id, lease_generation)."""
    _validate_non_empty_str(scan_id, "scan_id")
    valid_worker_id, valid_generation = _validate_worker_ownership(worker_id, lease_generation)
    now, cutoff = _active_lease_cutoff(lease_seconds)
    filters = [
        ScanJob.scan_id == scan_id,
        *_active_lease_filters(
            worker_id=valid_worker_id,
            lease_generation=valid_generation,
            cutoff=cutoff,
        ),
    ]
    values = {
        ScanJob.status: "FAILED",
        ScanJob.last_error: error_message[:2000],
        ScanJob.locked_by: None,
        ScanJob.locked_at: None,
        ScanJob.updated_at: now,
    }
    if not retain_raw_sbom:
        values[ScanJob.raw_content] = ""
    updated = db.query(ScanJob).filter(*filters).update(values, synchronize_session=False)
    if updated != 1:
        db.rollback()
        return False
    if not retain_raw_sbom:
        db.query(Scan).filter(Scan.id == scan_id).update(
            {Scan.raw_content_deleted: True},
            synchronize_session=False,
        )
    db.commit()
    return True


def _delete_scan_artifacts_in_tx(db: Session, scan_id: str) -> None:
    """Delete scan-scoped generated artifacts within the current DB transaction."""
    db.query(Finding).filter(Finding.scan_id == scan_id).delete(synchronize_session=False)
    db.query(Dependency).filter(Dependency.scan_id == scan_id).delete(synchronize_session=False)
    db.query(Component).filter(Component.scan_id == scan_id).delete(synchronize_session=False)
    db.query(RiskHistory).filter(RiskHistory.scan_id == scan_id).delete(synchronize_session=False)


def recover_stale_scan_jobs(db: Session, lease_seconds: Optional[int] = None) -> dict[str, int]:
    """Re-queue or fail jobs orphaned by an expired/crashed worker without stealing active leases."""
    now, cutoff = _active_lease_cutoff(lease_seconds)
    stale_running = (
        db.query(ScanJob)
        .filter(
            ScanJob.status == "RUNNING",
            or_(ScanJob.locked_at.is_(None), ScanJob.locked_at <= cutoff),
        )
        .all()
    )
    # Materialize primitives before looping/committing to avoid accessing expired ORM objects
    candidates = [
        (
            str(j.id),
            str(j.scan_id),
            int(j.attempts),
            int(j.max_attempts),
            bool((j.raw_content or "").strip()),
            int(j.lease_generation or 0),
        )
        for j in stale_running
    ]
    requeued = 0
    failed = 0
    for job_id, scan_id, attempts, max_attempts, has_raw, orig_gen in candidates:
        # Atomic condition guards against racing with an active heartbeat renewal or generation change
        stale_filter = [
            ScanJob.id == job_id,
            ScanJob.status == "RUNNING",
            ScanJob.lease_generation == orig_gen,
            or_(ScanJob.locked_at.is_(None), ScanJob.locked_at <= cutoff),
        ]
        if attempts < max_attempts and has_raw:
            updated = db.query(ScanJob).filter(*stale_filter).update(
                {
                    ScanJob.status: "QUEUED",
                    ScanJob.locked_by: None,
                    ScanJob.locked_at: None,
                    ScanJob.updated_at: now,
                    ScanJob.last_error: "Re-queued after worker interruption",
                },
                synchronize_session=False,
            )
            if updated == 1:
                _delete_scan_artifacts_in_tx(db, scan_id)
                db.query(Scan).filter(Scan.id == scan_id).update(
                    {Scan.status: "PENDING"},
                    synchronize_session=False,
                )
                db.commit()
                requeued += 1
            else:
                db.rollback()
        else:
            updated = db.query(ScanJob).filter(*stale_filter).update(
                {
                    ScanJob.status: "FAILED",
                    ScanJob.locked_by: None,
                    ScanJob.locked_at: None,
                    ScanJob.updated_at: now,
                    ScanJob.last_error: "Scan worker interrupted and max retry attempts exhausted",
                },
                synchronize_session=False,
            )
            if updated == 1:
                _delete_scan_artifacts_in_tx(db, scan_id)
                db.query(Scan).filter(Scan.id == scan_id).update(
                    {
                        Scan.status: "FAILED",
                        Scan.error_code: "WORKER_INTERRUPTED",
                        Scan.error_message: "Scan interrupted before completion and exceeded retry budget",
                        Scan.completed_at: utc_now(),
                    },
                    synchronize_session=False,
                )
                db.commit()
                failed += 1
            else:
                db.rollback()
    return {"requeued": requeued, "failed": failed}


def cleanup_partial_scan_artifacts(
    db: Session,
    scan_id: str,
    lease: Optional[ScanLease] = None,
) -> None:
    """Remove partial scan artifacts (including stale RiskHistory) for scan_id in a fenced transaction."""
    try:
        _acquire_fenced_job_lock(db, lease, scan_id=scan_id)
        _delete_scan_artifacts_in_tx(db, scan_id)
        db.commit()
    except (StaleLeaseError, ValueError):
        db.rollback()
        raise
    except Exception:
        db.rollback()
        if lease is not None:
            raise


# ---------- Component ----------

def save_components(
    db: Session,
    scan_id: str,
    components: list[dict],
    lease: Optional[ScanLease] = None,
):
    """Idempotently replace components for scan_id within a lease-fenced transaction."""
    deduped: dict[str, dict] = {}
    for comp_data in components:
        purl = str(comp_data.get("purl") or comp_data.get("name") or "")
        if purl not in deduped:
            deduped[purl] = comp_data

    try:
        _acquire_fenced_job_lock(db, lease, scan_id=scan_id)
        db.query(Component).filter(Component.scan_id == scan_id).delete(synchronize_session=False)
        for purl, comp_data in deduped.items():
            comp = Component(
                id=_deterministic_id("cmp", scan_id, purl),
                scan_id=scan_id,
                **comp_data,
            )
            db.add(comp)
        db.commit()
    except (StaleLeaseError, ValueError):
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        if lease is not None:
            logger.error(f"Fenced DB error saving components for scan {scan_id}: {e}")
            raise
        logger.error(f"DB error saving components for scan {scan_id}: {e}")
        _json_fallback_save("components", scan_id, {"components": list(deduped.values())})


def get_components(db: Session, scan_id: str) -> list[Component]:
    try:
        return db.query(Component).filter(Component.scan_id == scan_id).all()
    except Exception as e:
        logger.warning(f"DB error getting components for scan {scan_id}: {e}")
    data = _json_fallback_read("components", scan_id)
    if data and "components" in data:
        return [Component(**{k: v for k, v in c.items() if hasattr(Component, k)}) for c in data["components"]]
    return []


# ---------- Dependency ----------

def save_dependencies(
    db: Session,
    scan_id: str,
    edges: list[dict],
    lease: Optional[ScanLease] = None,
):
    """Idempotently replace dependency edges for scan_id within a lease-fenced transaction."""
    seen_edges: dict[tuple[str, str], dict] = {}
    for edge in edges:
        pair = (str(edge["parent_purl"]), str(edge["child_purl"]))
        if pair not in seen_edges:
            seen_edges[pair] = edge

    try:
        _acquire_fenced_job_lock(db, lease, scan_id=scan_id)
        db.query(Dependency).filter(Dependency.scan_id == scan_id).delete(synchronize_session=False)
        for (parent_purl, child_purl), _ in seen_edges.items():
            dep = Dependency(
                id=_deterministic_id("dep", scan_id, parent_purl, child_purl),
                scan_id=scan_id,
                parent_purl=parent_purl,
                child_purl=child_purl,
            )
            db.add(dep)
        db.commit()
    except (StaleLeaseError, ValueError):
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        if lease is not None:
            logger.error(f"Fenced DB error saving dependencies for scan {scan_id}: {e}")
            raise
        logger.error(f"DB error saving dependencies for scan {scan_id}: {e}")
        _json_fallback_save("dependencies", scan_id, {"edges": list(seen_edges.values())})


def get_dependencies(db: Session, scan_id: str) -> list[Dependency]:
    try:
        return db.query(Dependency).filter(Dependency.scan_id == scan_id).all()
    except Exception as e:
        logger.warning(f"DB error getting dependencies for scan {scan_id}: {e}")
    data = _json_fallback_read("dependencies", scan_id)
    if data and "edges" in data:
        return [
            Dependency(
                parent_purl=e.get("parent_purl", e.get("parent")),
                child_purl=e.get("child_purl", e.get("child")),
            )
            for e in data["edges"]
        ]
    return []


# ---------- Finding ----------

def save_findings(
    db: Session,
    scan_id: str,
    findings: list[dict],
    lease: Optional[ScanLease] = None,
):
    """Idempotently replace findings for scan_id within a lease-fenced transaction."""
    deduped: dict[tuple[str, str, str, str], dict] = {}
    for f_data in findings:
        key = (
            str(f_data.get("component_purl") or ""),
            str(f_data.get("category") or ""),
            str(f_data.get("cve_id") or ""),
            str(f_data.get("title") or ""),
        )
        if key not in deduped:
            deduped[key] = f_data

    try:
        _acquire_fenced_job_lock(db, lease, scan_id=scan_id)
        db.query(Finding).filter(Finding.scan_id == scan_id).delete(synchronize_session=False)
        for key, f_data in deduped.items():
            finding = Finding(
                id=_deterministic_id("fnd", scan_id, *key),
                scan_id=scan_id,
                **f_data,
            )
            db.add(finding)
        db.commit()
    except (StaleLeaseError, ValueError):
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        if lease is not None:
            logger.error(f"Fenced DB error saving findings for scan {scan_id}: {e}")
            raise
        logger.error(f"DB error saving findings for scan {scan_id}: {e}")
        _json_fallback_save("findings", scan_id, {"findings": list(deduped.values())})


def get_findings(db: Session, scan_id: str, category: str = None, severity: str = None) -> list[Finding]:
    try:
        q = db.query(Finding).filter(Finding.scan_id == scan_id)
        if category:
            q = q.filter(Finding.category == category)
        if severity:
            q = q.filter(Finding.severity == severity)
        return q.order_by(Finding.score.desc()).all()
    except Exception as e:
        logger.warning(f"DB error getting findings for scan {scan_id}: {e}")
    data = _json_fallback_read("findings", scan_id)
    if data and "findings" in data:
        findings = [Finding(**{k: v for k, v in f.items() if hasattr(Finding, k)}) for f in data["findings"]]
        if category:
            findings = [f for f in findings if f.category == category]
        if severity:
            findings = [f for f in findings if f.severity == severity]
        return findings
    return []


# ---------- Risk History ----------

def save_risk_history(
    db: Session,
    project_id: str,
    scan_id: str,
    score: float,
    risk_level: str,
    confidence: float = None,
    total_findings: int = 0,
    critical_count: int = 0,
    high_count: int = 0,
    medium_count: int = 0,
    low_count: int = 0,
    lease: Optional[ScanLease] = None,
):
    """Idempotently upsert risk_history entry for scan_id within a lease-fenced transaction."""
    rh_id = _deterministic_id("rh", scan_id)
    try:
        _acquire_fenced_job_lock(db, lease, scan_id=scan_id)
        db.query(RiskHistory).filter(RiskHistory.scan_id == scan_id).delete(synchronize_session=False)
        rh = RiskHistory(
            id=rh_id,
            project_id=project_id,
            scan_id=scan_id,
            score=score,
            risk_level=risk_level,
            confidence=confidence,
            total_findings=total_findings,
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
        )
        db.add(rh)
        db.commit()
    except (StaleLeaseError, ValueError):
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        if lease is not None:
            logger.error(f"Fenced DB error saving risk history for scan {scan_id}: {e}")
            raise
        logger.error(f"DB error saving risk history: {e}")
        _json_fallback_save(
            "risk_history",
            rh_id,
            {
                "id": rh_id,
                "project_id": project_id,
                "scan_id": scan_id,
                "score": score,
                "risk_level": risk_level,
                "confidence": confidence,
                "total_findings": total_findings,
                "critical_count": critical_count,
                "high_count": high_count,
                "medium_count": medium_count,
                "low_count": low_count,
                "created_at": str(utc_now()),
            },
        )


def get_risk_history(db: Session, project_id: str) -> list[RiskHistory]:
    try:
        return (
            db.query(RiskHistory)
            .filter(RiskHistory.project_id == project_id)
            .order_by(RiskHistory.created_at.asc())
            .all()
        )
    except Exception as e:
        logger.warning(f"DB error getting risk history for project {project_id}: {e}")
    items = _json_fallback_list("risk_history")
    matched = [
        RiskHistory(**{k: v for k, v in item.items() if hasattr(RiskHistory, k)})
        for item in items
        if item.get("project_id") == project_id
    ]
    return matched


# ---------- Policy ----------

def create_policy(db: Session, project_id: str, name: str, environment: str, rules: dict) -> Policy:
    policy = Policy(
        id=generate_id("pol"),
        project_id=project_id,
        name=name,
        environment=environment,
        rules=rules,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return policy


def get_policies(db: Session, project_id: str) -> list[Policy]:
    return (
        db.query(Policy)
        .filter(Policy.project_id == project_id, Policy.is_active.is_(True))
        .order_by(Policy.created_at.desc())
        .all()
    )


def get_policy(db: Session, policy_id: str, project_id: Optional[str] = None) -> Optional[Policy]:
    q = db.query(Policy).filter(Policy.id == policy_id)
    if project_id:
        q = q.filter(Policy.project_id == project_id)
    return q.first()


def delete_policy(db: Session, policy_id: str, project_id: Optional[str] = None) -> bool:
    pol = get_policy(db, policy_id, project_id=project_id)
    if pol:
        db.delete(pol)
        db.commit()
        return True
    return False


# ---------- Audit ----------

def _audit(
    db: Session,
    org_id: Optional[str],
    user_id: Optional[str],
    action: str,
    resource_type: str = None,
    resource_id: str = None,
    details: dict = None,
    lease: Optional[ScanLease] = None,
):
    """Internal audit log helper."""
    log = AuditLog(
        id=generate_id("aud"),
        organization_id=org_id,
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details,
    )
    try:
        _acquire_fenced_job_lock(db, lease)
        db.add(log)
        db.commit()
    except (StaleLeaseError, ValueError):
        db.rollback()
        raise
    except Exception:
        db.rollback()
        if lease is not None:
            raise
        logger.warning(f"Audit log failed for action={action}")


def save_audit_event(
    db: Session,
    action: str,
    resource_type: str = None,
    resource_id: str = None,
    details: dict = None,
    org_id: str = None,
    user_id: str = None,
    lease: Optional[ScanLease] = None,
):
    _audit(db, org_id, user_id, action, resource_type, resource_id, details, lease=lease)


def get_audit_logs(
    db: Session,
    org_id: str = None,
    project_id: str = None,
    limit: int = 100,
) -> list[AuditLog]:
    q = db.query(AuditLog)
    if org_id:
        # Strict tenant isolation: never expose NULL-org rows to org_default (ISS-25)
        q = q.filter(AuditLog.organization_id == org_id)
    if project_id:
        project_scans = {
            s.id for s in db.query(Scan.id).filter(Scan.project_id == project_id).all()
        }
        target_ids = {project_id} | project_scans
        candidates = (
            q.filter(
                or_(
                    AuditLog.resource_id.in_(target_ids),
                    AuditLog.details.isnot(None),
                )
            )
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .all()
        )
        filtered = []
        for entry in candidates:
            if entry.resource_id in target_ids:
                filtered.append(entry)
            elif isinstance(entry.details, dict) and entry.details.get("project_id") == project_id:
                filtered.append(entry)
            if len(filtered) >= limit:
                break
        return filtered
    return q.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(limit).all()


# ---------- Vulnerability Intelligence & Sync State ----------


_DEFAULT_INTELLIGENCE_SOURCES = (
    ("osv", "ENABLE_OSV", "OSV_SYNC_INTERVAL_SECONDS"),
    ("ghsa", "ENABLE_GHSA", "GHSA_SYNC_INTERVAL_SECONDS"),
    ("nvd", "ENABLE_NVD", "NVD_SYNC_INTERVAL_SECONDS"),
    ("cisa_kev", "ENABLE_CISA_KEV", "KEV_SYNC_INTERVAL_SECONDS"),
    ("cve_cna", "ENABLE_CVE_CNA", "CVE_CNA_SYNC_INTERVAL_SECONDS"),
)


def _norm_naive_dt(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _dialect_insert(db: Session, model):
    """Return dialect-specific INSERT builder supporting ON CONFLICT for PostgreSQL and SQLite."""
    dialect = (getattr(getattr(db, "bind", None), "dialect", None) or getattr(db.get_bind(), "dialect", None))
    d_name = (getattr(dialect, "name", "") or "").lower()
    if d_name == "postgresql":
        return pg_insert(model)
    if d_name == "sqlite":
        return sqlite_insert(model)
    return None


def ensure_intelligence_source_states(db: Session) -> list[IntelligenceSourceState]:
    """Ensure source-state rows exist for OSV, GHSA, NVD, CISA KEV, and CVE CNA without overwriting sync history."""
    now = _naive_utc_now()
    ins_builder = _dialect_insert(db, IntelligenceSourceState)
    dirty = False
    for src, flag_attr, interval_attr in _DEFAULT_INTELLIGENCE_SOURCES:
        enabled = bool(getattr(settings, flag_attr, True))
        interval = max(60, int(getattr(settings, interval_attr, 900) or 900))
        existing = db.query(IntelligenceSourceState).filter(IntelligenceSourceState.source == src).first()
        if not existing:
            if ins_builder is not None:
                stmt = ins_builder.values(
                    source=src,
                    enabled=enabled,
                    status="STALE",
                    sync_interval_seconds=interval,
                    consecutive_failures=0,
                    records_fetched=0,
                    records_updated=0,
                    lease_generation=0,
                    updated_at=now,
                ).on_conflict_do_nothing(index_elements=["source"])
                db.execute(stmt)
                dirty = True
            else:
                try:
                    with db.begin_nested():
                        db.add(
                            IntelligenceSourceState(
                                source=src,
                                enabled=enabled,
                                status="STALE",
                                sync_interval_seconds=interval,
                                updated_at=now,
                            )
                        )
                        db.flush()
                    dirty = True
                except IntegrityError:
                    pass
        else:
            changed = False
            if existing.enabled != enabled:
                existing.enabled = enabled
                changed = True
            if existing.sync_interval_seconds != interval:
                existing.sync_interval_seconds = interval
                changed = True
            if changed:
                existing.updated_at = now
                dirty = True

    if dirty:
        db.commit()

    return (
        db.query(IntelligenceSourceState)
        .order_by(IntelligenceSourceState.source.asc())
        .all()
    )


def list_intelligence_source_states(db: Session) -> list[IntelligenceSourceState]:
    return ensure_intelligence_source_states(db)


def list_due_intelligence_sources(db: Session) -> list[IntelligenceSourceState]:
    now = _naive_utc_now()
    states = ensure_intelligence_source_states(db)
    due: list[IntelligenceSourceState] = []
    for st in states:
        if not st.enabled:
            continue
        if st.status == "SYNCING" and st.lease_expires_at and _norm_naive_dt(st.lease_expires_at) >= now:
            continue
        if st.next_scheduled_sync_at is None or _norm_naive_dt(st.next_scheduled_sync_at) <= now:
            due.append(st)
    return due


def claim_intelligence_sync_lease(
    db: Session,
    source: str,
    worker_id: str,
    lease_seconds: Optional[int] = None,
) -> Optional[tuple[str, int]]:
    """Atomically claim a DB-backed sync lease for a single source (prevents duplicate worker syncs)."""
    ensure_intelligence_source_states(db)
    lease_ttl = max(30, int(lease_seconds or getattr(settings, "INTELLIGENCE_SYNC_LEASE_SECONDS", 300) or 300))
    now = _naive_utc_now()
    expires_at = now + timedelta(seconds=lease_ttl)

    updated = (
        db.query(IntelligenceSourceState)
        .filter(
            IntelligenceSourceState.source == source,
            or_(
                IntelligenceSourceState.status != "SYNCING",
                IntelligenceSourceState.lease_expires_at.is_(None),
                IntelligenceSourceState.lease_expires_at < now,
            ),
        )
        .update(
            {
                IntelligenceSourceState.status: "SYNCING",
                IntelligenceSourceState.lease_owner: worker_id,
                IntelligenceSourceState.lease_generation: IntelligenceSourceState.lease_generation + 1,
                IntelligenceSourceState.lease_expires_at: expires_at,
                IntelligenceSourceState.last_attempt_at: now,
                IntelligenceSourceState.worker_heartbeat_at: now,
                IntelligenceSourceState.updated_at: now,
            },
            synchronize_session=False,
        )
    )
    if updated != 1:
        db.rollback()
        return None
    db.commit()
    row = db.query(IntelligenceSourceState).filter(IntelligenceSourceState.source == source).first()
    if not row or row.lease_owner != worker_id:
        return None
    return (source, int(row.lease_generation))


def complete_intelligence_sync_lease(
    db: Session,
    source: str,
    worker_id: str,
    lease_generation: int,
    *,
    records_fetched: int = 0,
    records_updated: int = 0,
    duration_ms: float = 0.0,
    last_source_update_at: Optional[datetime] = None,
    source_cursor: Optional[str] = None,
    catalog_version: Optional[str] = None,
) -> bool:
    """Complete a fenced intelligence sync lease cleanly without fabricating upstream timestamps."""
    now = _naive_utc_now()
    row = db.query(IntelligenceSourceState).filter(IntelligenceSourceState.source == source).first()
    if not row:
        return False
    interval = max(60, int(row.sync_interval_seconds or 900))
    next_due = now + timedelta(seconds=interval)

    values = {
        IntelligenceSourceState.status: "FRESH",
        IntelligenceSourceState.last_success_at: now,
        IntelligenceSourceState.next_scheduled_sync_at: next_due,
        IntelligenceSourceState.last_duration_ms: round(float(duration_ms), 2),
        IntelligenceSourceState.records_fetched: int(records_fetched),
        IntelligenceSourceState.records_updated: int(records_updated),
        IntelligenceSourceState.consecutive_failures: 0,
        IntelligenceSourceState.last_error: None,
        IntelligenceSourceState.lease_owner: None,
        IntelligenceSourceState.lease_expires_at: None,
        IntelligenceSourceState.worker_heartbeat_at: now,
        IntelligenceSourceState.updated_at: now,
    }
    if last_source_update_at is not None:
        values[IntelligenceSourceState.last_source_update_at] = _norm_naive_dt(last_source_update_at)
    if source_cursor is not None:
        values[IntelligenceSourceState.source_cursor] = source_cursor
    if catalog_version is not None:
        values[IntelligenceSourceState.catalog_version] = catalog_version

    updated = (
        db.query(IntelligenceSourceState)
        .filter(
            IntelligenceSourceState.source == source,
            IntelligenceSourceState.lease_owner == worker_id,
            IntelligenceSourceState.lease_generation == lease_generation,
            IntelligenceSourceState.status == "SYNCING",
        )
        .update(values, synchronize_session=False)
    )
    if updated != 1:
        db.rollback()
        return False
    db.commit()
    return True


def fail_intelligence_sync_lease(
    db: Session,
    source: str,
    worker_id: str,
    lease_generation: int,
    *,
    error_message: str,
    duration_ms: float = 0.0,
) -> bool:
    """Release a failed sync lease as DEGRADED (preserving cached advisories) or UNAVAILABLE."""
    now = _naive_utc_now()
    row = db.query(IntelligenceSourceState).filter(IntelligenceSourceState.source == source).first()
    if not row:
        return False
    target_status = "DEGRADED" if row.last_success_at is not None else "UNAVAILABLE"
    interval = max(60, int(row.sync_interval_seconds or 900))
    # Retry failed syncs reasonably without tight spin loops
    backoff_secs = min(interval, max(60, 60 * (2 ** min(int(row.consecutive_failures or 0), 4))))

    updated = (
        db.query(IntelligenceSourceState)
        .filter(
            IntelligenceSourceState.source == source,
            IntelligenceSourceState.lease_owner == worker_id,
            IntelligenceSourceState.lease_generation == lease_generation,
            IntelligenceSourceState.status == "SYNCING",
        )
        .update(
            {
                IntelligenceSourceState.status: target_status,
                IntelligenceSourceState.consecutive_failures: IntelligenceSourceState.consecutive_failures + 1,
                IntelligenceSourceState.last_error: str(error_message or "Sync failed")[:500],
                IntelligenceSourceState.last_duration_ms: round(float(duration_ms), 2),
                IntelligenceSourceState.next_scheduled_sync_at: now + timedelta(seconds=backoff_secs),
                IntelligenceSourceState.lease_owner: None,
                IntelligenceSourceState.lease_expires_at: None,
                IntelligenceSourceState.worker_heartbeat_at: now,
                IntelligenceSourceState.updated_at: now,
            },
            synchronize_session=False,
        )
    )
    if updated != 1:
        db.rollback()
        return False
    db.commit()
    return True


def start_sync_history(
    db: Session,
    source: str,
    trigger: str = "scheduled",
    triggered_by: Optional[str] = None,
) -> IntelligenceSyncHistory:
    entry = IntelligenceSyncHistory(
        id=generate_id("syn"),
        source=source,
        trigger=trigger,
        triggered_by=triggered_by,
        status="RUNNING",
        started_at=_naive_utc_now(),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def finish_sync_history(
    db: Session,
    history_id: str,
    *,
    status: str,
    duration_ms: float,
    records_fetched: int = 0,
    records_upserted: int = 0,
    source_updated_at: Optional[datetime] = None,
    error_message: Optional[str] = None,
    details: Optional[dict] = None,
) -> None:
    row = db.query(IntelligenceSyncHistory).filter(IntelligenceSyncHistory.id == history_id).first()
    if not row:
        return
    row.status = status
    row.completed_at = _naive_utc_now()
    row.duration_ms = round(float(duration_ms), 2)
    row.records_fetched = int(records_fetched)
    row.records_upserted = int(records_upserted)
    row.source_updated_at = _norm_naive_dt(source_updated_at)
    row.error_message = str(error_message)[:500] if error_message else None
    row.details = details
    db.commit()


def list_sync_history(
    db: Session,
    source: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> list[IntelligenceSyncHistory]:
    q = db.query(IntelligenceSyncHistory)
    if source:
        q = q.filter(IntelligenceSyncHistory.source == source)
    return (
        q.order_by(IntelligenceSyncHistory.started_at.desc(), IntelligenceSyncHistory.id.desc())
        .offset(max(0, int(offset)))
        .limit(min(max(1, int(limit)), 200))
        .all()
    )


def _advisory_snapshot(
    *,
    source: str,
    source_advisory_id: str,
    source_updated_at: Optional[datetime],
    last_fetched_at: Optional[datetime],
    advisory_status: str,
    severity: str,
    cvss_score: Optional[float],
    affected_versions: list,
    affected_ranges: list,
    fixed_versions: list,
    superseded_at: datetime,
) -> dict:
    return {
        "source": source,
        "source_advisory_id": source_advisory_id,
        "source_updated_at": source_updated_at.isoformat() if source_updated_at else None,
        "last_fetched_at": last_fetched_at.isoformat() if last_fetched_at else None,
        "advisory_status": advisory_status or "ACTIVE",
        "severity": severity or "UNKNOWN",
        "cvss_score": cvss_score,
        "affected_versions": list(affected_versions or []),
        "affected_ranges": list(affected_ranges or []),
        "fixed_versions": list(fixed_versions or []),
        "superseded_at": superseded_at.isoformat(),
    }


def _apply_advisory_update_to_row(
    existing: VulnerabilityAdvisory,
    item: dict,
    batch_snaps: list[dict],
    now: datetime,
) -> bool:
    """Apply monotonic upstream revision update to an existing VulnerabilityAdvisory row.

    Returns True when the row was updated or revalidated, False if skipped as stale.
    """
    existing_upd = _norm_naive_dt(existing.source_updated_at)
    pub_dt = _norm_naive_dt(item.get("published_at"))
    src_upd = _norm_naive_dt(item.get("source_updated_at"))
    fetched_dt = _norm_naive_dt(item.get("last_fetched_at")) or now
    validated_dt = _norm_naive_dt(item.get("last_validated_at")) or now
    inc_raw = dict(item.get("raw_metadata") or {}) if isinstance(item.get("raw_metadata"), dict) else {}

    # Enforce monotonic upstream revision precedence: stale or untimestamped payloads never overwrite newer records.
    if existing_upd is not None and (src_upd is None or src_upd < existing_upd):
        return False

    adv_status = str(item.get("advisory_status") or "ACTIVE").upper()
    is_withdrawn = adv_status == "WITHDRAWN"
    is_rejected = adv_status == "REJECTED"

    new_title = item.get("title") or existing.title
    new_summary = (
        item.get("description")
        if item.get("description") is not None
        else (item.get("summary") if item.get("summary") is not None else existing.summary)
    )
    new_severity = item.get("severity") or existing.severity
    new_cvss = item.get("cvss_score") if item.get("cvss_score") is not None else existing.cvss_score
    new_aff_versions = (
        list(item["affected_versions"])
        if "affected_versions" in item and item["affected_versions"] is not None
        else list(existing.affected_versions or [])
    )
    new_aff_ranges = (
        list(item["affected_ranges"])
        if "affected_ranges" in item and item["affected_ranges"] is not None
        else list(existing.affected_ranges or [])
    )
    new_fixed = (
        list(item["fixed_versions"])
        if "fixed_versions" in item and item["fixed_versions"] is not None
        else list(existing.fixed_versions or [])
    )

    same_revision_ts = existing_upd is not None and src_upd is not None and src_upd == existing_upd
    content_changed = (
        (existing.advisory_status or "ACTIVE").upper() != adv_status
        or (existing.severity or "UNKNOWN") != new_severity
        or existing.cvss_score != new_cvss
        or list(existing.affected_versions or []) != new_aff_versions
        or list(existing.affected_ranges or []) != new_aff_ranges
        or list(existing.fixed_versions or []) != new_fixed
    )

    existing_raw = dict(existing.raw_metadata or {}) if isinstance(existing.raw_metadata, dict) else {}
    history = list(existing_raw.get("revision_history") or [])
    rev_count = int(existing_raw.get("revision_count") or 1)

    if batch_snaps:
        history.extend(batch_snaps)
        rev_count += len(batch_snaps)

    if content_changed and (not same_revision_ts or existing_upd is None or src_upd > existing_upd):
        history.append(
            _advisory_snapshot(
                source=existing.source,
                source_advisory_id=existing.source_advisory_id,
                source_updated_at=existing_upd,
                last_fetched_at=_norm_naive_dt(existing.last_fetched_at),
                advisory_status=existing.advisory_status or "ACTIVE",
                severity=existing.severity or "UNKNOWN",
                cvss_score=existing.cvss_score,
                affected_versions=list(existing.affected_versions or []),
                affected_ranges=list(existing.affected_ranges or []),
                fixed_versions=list(existing.fixed_versions or []),
                superseded_at=now,
            )
        )
        rev_count += 1

    # Same-revision re-validation: update timestamps and KEV enrichment only unless revision actually advanced.
    if same_revision_ts and not content_changed:
        existing.last_fetched_at = fetched_dt
        existing.last_validated_at = validated_dt
        existing.is_kev = bool(item.get("is_kev") or existing.is_kev)
        if item.get("kev_metadata"):
            existing.kev_metadata = item.get("kev_metadata")
        if batch_snaps:
            merged_raw = {**existing_raw, **inc_raw}
            merged_raw["revision_history"] = history[-10:]
            merged_raw["revision_count"] = rev_count
            existing.raw_metadata = merged_raw
        return True

    existing.cve_id = item.get("cve_id") if item.get("cve_id") is not None else existing.cve_id
    existing.ghsa_id = item.get("ghsa_id") if item.get("ghsa_id") is not None else existing.ghsa_id
    existing.osv_id = item.get("osv_id") if item.get("osv_id") is not None else existing.osv_id
    existing.aliases = (
        list(item["aliases"])
        if "aliases" in item and item["aliases"] is not None
        else (existing.aliases or [])
    )
    existing.title = new_title
    existing.summary = new_summary
    existing.severity = new_severity
    existing.cvss_score = new_cvss
    existing.affected_versions = new_aff_versions
    existing.affected_ranges = new_aff_ranges
    existing.fixed_versions = new_fixed
    existing.references = (
        list(item["references"])
        if "references" in item and item["references"] is not None
        else (existing.references or [])
    )
    existing.is_kev = bool(item.get("is_kev") or existing.is_kev)
    if item.get("kev_metadata"):
        existing.kev_metadata = item.get("kev_metadata")
    existing.is_withdrawn = is_withdrawn
    existing.is_rejected = is_rejected
    existing.advisory_status = adv_status
    if pub_dt:
        existing.published_at = pub_dt
    if src_upd:
        existing.source_updated_at = src_upd
    existing.last_fetched_at = fetched_dt
    existing.last_validated_at = validated_dt
    merged_raw = {**existing_raw, **inc_raw}
    merged_raw["revision_history"] = history[-10:]
    merged_raw["revision_count"] = rev_count
    existing.raw_metadata = merged_raw
    return True


def _apply_advisory_update_atomic(
    db: Session,
    existing: VulnerabilityAdvisory,
    item: dict,
    batch_snaps: list[dict],
    now: datetime,
) -> bool:
    """Atomically apply monotonic upstream revision update using DB-level timestamp guard.

    Prevents concurrent lost-update races on both SQLite and PostgreSQL by requiring
    (source_updated_at IS NULL OR source_updated_at <= incoming_src_upd) in the UPDATE WHERE clause.
    """
    existing_upd = _norm_naive_dt(existing.source_updated_at)
    pub_dt = _norm_naive_dt(item.get("published_at"))
    src_upd = _norm_naive_dt(item.get("source_updated_at"))
    fetched_dt = _norm_naive_dt(item.get("last_fetched_at")) or now
    validated_dt = _norm_naive_dt(item.get("last_validated_at")) or now
    inc_raw = dict(item.get("raw_metadata") or {}) if isinstance(item.get("raw_metadata"), dict) else {}

    if existing_upd is not None and (src_upd is None or src_upd < existing_upd):
        return False

    adv_status = str(item.get("advisory_status") or "ACTIVE").upper()
    is_withdrawn = adv_status == "WITHDRAWN"
    is_rejected = adv_status == "REJECTED"

    new_title = item.get("title") or existing.title
    new_summary = (
        item.get("description")
        if item.get("description") is not None
        else (item.get("summary") if item.get("summary") is not None else existing.summary)
    )
    new_severity = item.get("severity") or existing.severity
    new_cvss = item.get("cvss_score") if item.get("cvss_score") is not None else existing.cvss_score
    new_aff_versions = (
        list(item["affected_versions"])
        if "affected_versions" in item and item["affected_versions"] is not None
        else list(existing.affected_versions or [])
    )
    new_aff_ranges = (
        list(item["affected_ranges"])
        if "affected_ranges" in item and item["affected_ranges"] is not None
        else list(existing.affected_ranges or [])
    )
    new_fixed = (
        list(item["fixed_versions"])
        if "fixed_versions" in item and item["fixed_versions"] is not None
        else list(existing.fixed_versions or [])
    )

    same_revision_ts = existing_upd is not None and src_upd is not None and src_upd == existing_upd
    content_changed = (
        (existing.advisory_status or "ACTIVE").upper() != adv_status
        or (existing.severity or "UNKNOWN") != new_severity
        or existing.cvss_score != new_cvss
        or list(existing.affected_versions or []) != new_aff_versions
        or list(existing.affected_ranges or []) != new_aff_ranges
        or list(existing.fixed_versions or []) != new_fixed
    )

    existing_raw = dict(existing.raw_metadata or {}) if isinstance(existing.raw_metadata, dict) else {}
    history = list(existing_raw.get("revision_history") or [])
    rev_count = int(existing_raw.get("revision_count") or 1)
    if batch_snaps:
        history.extend(batch_snaps)
        rev_count += len(batch_snaps)

    if content_changed and (not same_revision_ts or existing_upd is None or src_upd > existing_upd):
        history.append(
            _advisory_snapshot(
                source=existing.source,
                source_advisory_id=existing.source_advisory_id,
                source_updated_at=existing_upd,
                last_fetched_at=_norm_naive_dt(existing.last_fetched_at),
                advisory_status=existing.advisory_status or "ACTIVE",
                severity=existing.severity or "UNKNOWN",
                cvss_score=existing.cvss_score,
                affected_versions=list(existing.affected_versions or []),
                affected_ranges=list(existing.affected_ranges or []),
                fixed_versions=list(existing.fixed_versions or []),
                superseded_at=now,
            )
        )
        rev_count += 1

    if same_revision_ts and not content_changed:
        values: dict = {
            "last_fetched_at": fetched_dt,
            "last_validated_at": validated_dt,
            "is_kev": bool(item.get("is_kev") or existing.is_kev),
        }
        if item.get("kev_metadata"):
            values["kev_metadata"] = item.get("kev_metadata")
        if batch_snaps:
            merged_raw = {**existing_raw, **inc_raw}
            merged_raw["revision_history"] = history[-10:]
            merged_raw["revision_count"] = rev_count
            values["raw_metadata"] = merged_raw
    else:
        merged_raw = {**existing_raw, **inc_raw}
        merged_raw["revision_history"] = history[-10:]
        merged_raw["revision_count"] = rev_count
        values = {
            "cve_id": item.get("cve_id") if item.get("cve_id") is not None else existing.cve_id,
            "ghsa_id": item.get("ghsa_id") if item.get("ghsa_id") is not None else existing.ghsa_id,
            "osv_id": item.get("osv_id") if item.get("osv_id") is not None else existing.osv_id,
            "aliases": (
                list(item["aliases"])
                if "aliases" in item and item["aliases"] is not None
                else (existing.aliases or [])
            ),
            "title": new_title,
            "summary": new_summary,
            "severity": new_severity,
            "cvss_score": new_cvss,
            "affected_versions": new_aff_versions,
            "affected_ranges": new_aff_ranges,
            "fixed_versions": new_fixed,
            "references": (
                list(item["references"])
                if "references" in item and item["references"] is not None
                else (existing.references or [])
            ),
            "is_kev": bool(item.get("is_kev") or existing.is_kev),
            "is_withdrawn": is_withdrawn,
            "is_rejected": is_rejected,
            "advisory_status": adv_status,
            "last_fetched_at": fetched_dt,
            "last_validated_at": validated_dt,
            "raw_metadata": merged_raw,
        }
        if item.get("kev_metadata"):
            values["kev_metadata"] = item.get("kev_metadata")
        if pub_dt:
            values["published_at"] = pub_dt
        if src_upd:
            values["source_updated_at"] = src_upd

    if src_upd is None:
        ts_guard = VulnerabilityAdvisory.source_updated_at.is_(None)
    else:
        ts_guard = or_(
            VulnerabilityAdvisory.source_updated_at.is_(None),
            VulnerabilityAdvisory.source_updated_at <= src_upd,
        )

    res = db.execute(
        update(VulnerabilityAdvisory)
        .where(VulnerabilityAdvisory.id == existing.id, ts_guard)
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    db.expire(existing)
    return (res.rowcount or 0) == 1


def upsert_normalized_advisories(db: Session, records: list) -> dict[str, int]:
    """Transactionally upsert normalized vulnerability advisories with monotonic revision precedence & concurrency safety."""
    if not records:
        return {"fetched": 0, "upserted": 0, "skipped_stale": 0}

    now = _naive_utc_now()
    deduped: dict[tuple[str, str, str, str], dict] = {}
    intra_superseded: dict[tuple[str, str, str, str], list[dict]] = {}
    skipped_stale = 0

    for rec in records:
        item = rec.model_dump() if hasattr(rec, "model_dump") else dict(rec)
        source = str(item.get("source") or "").strip().lower()
        adv_id = str(item.get("source_advisory_id") or item.get("cve_id") or "").strip()
        eco = str(item.get("ecosystem") or "GLOBAL").strip()
        pkg = str(item.get("package_name") or item.get("cve_id") or adv_id).strip().lower()
        if not source or not adv_id or not pkg:
            continue
        key = (source, adv_id, eco, pkg)
        item["source"] = source
        item["source_advisory_id"] = adv_id
        item["ecosystem"] = eco
        item["package_name"] = pkg

        existing_in_batch = deduped.get(key)
        if existing_in_batch is not None:
            cur_dt = _norm_naive_dt(existing_in_batch.get("source_updated_at"))
            inc_dt = _norm_naive_dt(item.get("source_updated_at"))
            if cur_dt is not None and (inc_dt is None or inc_dt < cur_dt):
                skipped_stale += 1
                continue
            if cur_dt is None or (inc_dt is not None and inc_dt > cur_dt):
                snap = _advisory_snapshot(
                    source=source,
                    source_advisory_id=adv_id,
                    source_updated_at=cur_dt,
                    last_fetched_at=_norm_naive_dt(existing_in_batch.get("last_fetched_at")),
                    advisory_status=str(existing_in_batch.get("advisory_status") or "ACTIVE").upper(),
                    severity=str(existing_in_batch.get("severity") or "UNKNOWN"),
                    cvss_score=existing_in_batch.get("cvss_score"),
                    affected_versions=list(existing_in_batch.get("affected_versions") or []),
                    affected_ranges=list(existing_in_batch.get("affected_ranges") or []),
                    fixed_versions=list(existing_in_batch.get("fixed_versions") or []),
                    superseded_at=now,
                )
                intra_superseded.setdefault(key, []).append(snap)
        deduped[key] = item

    upserted = 0
    dialect = db.bind.dialect.name if db.bind is not None else ""
    for key, item in sorted(deduped.items(), key=lambda kv: kv[0]):
        source, adv_id, eco, pkg = key
        query = db.query(VulnerabilityAdvisory).filter(
            VulnerabilityAdvisory.source == source,
            VulnerabilityAdvisory.source_advisory_id == adv_id,
            VulnerabilityAdvisory.ecosystem == eco,
            VulnerabilityAdvisory.package_name == pkg,
        )
        if dialect == "postgresql":
            query = query.with_for_update()
        existing = query.first()
        batch_snaps = intra_superseded.get(key, [])

        if existing:
            if _apply_advisory_update_atomic(db, existing, item, batch_snaps, now):
                upserted += 1
            else:
                skipped_stale += 1
            continue

        adv_status = str(item.get("advisory_status") or "ACTIVE").upper()
        is_withdrawn = adv_status == "WITHDRAWN"
        is_rejected = adv_status == "REJECTED"
        pub_dt = _norm_naive_dt(item.get("published_at"))
        src_upd = _norm_naive_dt(item.get("source_updated_at"))
        fetched_dt = _norm_naive_dt(item.get("last_fetched_at")) or now
        validated_dt = _norm_naive_dt(item.get("last_validated_at")) or now
        inc_raw = dict(item.get("raw_metadata") or {}) if isinstance(item.get("raw_metadata"), dict) else {}
        row_raw = dict(inc_raw)
        row_raw["revision_history"] = batch_snaps[-10:]
        row_raw["revision_count"] = 1 + len(batch_snaps)
        row = VulnerabilityAdvisory(
            id=_deterministic_id("adv", source, adv_id, eco, pkg),
            source=source,
            source_advisory_id=adv_id,
            cve_id=item.get("cve_id"),
            ghsa_id=item.get("ghsa_id"),
            osv_id=item.get("osv_id"),
            aliases=item.get("aliases") or [],
            ecosystem=eco,
            package_name=pkg,
            title=item.get("title"),
            summary=item.get("description") or item.get("summary"),
            severity=item.get("severity") or "UNKNOWN",
            cvss_score=item.get("cvss_score"),
            affected_versions=item.get("affected_versions") or [],
            affected_ranges=item.get("affected_ranges") or [],
            fixed_versions=item.get("fixed_versions") or [],
            references=item.get("references") or [],
            is_kev=bool(item.get("is_kev", False)),
            kev_metadata=item.get("kev_metadata"),
            is_withdrawn=is_withdrawn,
            is_rejected=is_rejected,
            advisory_status=adv_status,
            published_at=pub_dt,
            source_updated_at=src_upd,
            last_fetched_at=fetched_dt,
            last_validated_at=validated_dt,
            raw_metadata=row_raw,
        )
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
            upserted += 1
        except IntegrityError:
            # Concurrent worker inserted the same composite advisory key; re-read and apply monotonic rules
            raced_q = db.query(VulnerabilityAdvisory).filter(
                VulnerabilityAdvisory.source == source,
                VulnerabilityAdvisory.source_advisory_id == adv_id,
                VulnerabilityAdvisory.ecosystem == eco,
                VulnerabilityAdvisory.package_name == pkg,
            )
            if dialect == "postgresql":
                raced_q = raced_q.with_for_update()
            raced_existing = raced_q.first()
            if not raced_existing:
                raise
            if _apply_advisory_update_atomic(db, raced_existing, item, batch_snaps, now):
                upserted += 1
            else:
                skipped_stale += 1

    db.commit()
    return {"fetched": len(records), "upserted": upserted, "skipped_stale": skipped_stale}


def touch_validated_advisories(
    db: Session,
    *,
    source: str,
    advisory_ids: list[str],
    validated_at: Optional[datetime] = None,
) -> int:
    """Refresh last_validated_at and last_fetched_at for advisories confirmed unchanged by upstream."""
    clean_ids = sorted({str(i).strip() for i in advisory_ids if i and str(i).strip()})
    src = (source or "").strip().lower()
    if not src or not clean_ids:
        return 0
    ts = _norm_naive_dt(validated_at) or _naive_utc_now()
    updated = 0
    for i in range(0, len(clean_ids), 200):
        chunk = clean_ids[i : i + 200]
        count = (
            db.query(VulnerabilityAdvisory)
            .filter(
                VulnerabilityAdvisory.source == src,
                VulnerabilityAdvisory.source_advisory_id.in_(chunk),
            )
            .update(
                {
                    VulnerabilityAdvisory.last_validated_at: ts,
                    VulnerabilityAdvisory.last_fetched_at: ts,
                },
                synchronize_session=False,
            )
        )
        updated += int(count or 0)
    if updated:
        db.commit()
    return updated


def query_normalized_advisories(
    db: Session,
    *,
    ecosystem: str,
    package_name: str,
    sources: Optional[list[str]] = None,
    include_inactive: bool = False,
    include_global_package_match: bool = False,
) -> list[VulnerabilityAdvisory]:
    """Query cached normalized advisories by package name and ecosystem."""
    pkg_lower = (package_name or "").strip().lower()
    if not pkg_lower:
        return []
    q = db.query(VulnerabilityAdvisory).filter(VulnerabilityAdvisory.package_name == pkg_lower)
    eco_clean = (ecosystem or "").strip()
    if eco_clean and eco_clean.upper() != "UNKNOWN":
        allowed_ecos = [eco_clean, eco_clean.lower(), eco_clean.upper()]
        if eco_clean.lower() == "pypi":
            allowed_ecos.extend(["PyPI", "pypi", "PIP"])
        elif eco_clean.lower() == "npm":
            allowed_ecos.extend(["npm", "NPM"])
        if include_global_package_match:
            allowed_ecos.append("GLOBAL")
        q = q.filter(VulnerabilityAdvisory.ecosystem.in_(list(dict.fromkeys(allowed_ecos))))
    if sources:
        q = q.filter(VulnerabilityAdvisory.source.in_([s.lower() for s in sources]))
    if not include_inactive:
        q = q.filter(
            VulnerabilityAdvisory.advisory_status == "ACTIVE",
            VulnerabilityAdvisory.is_withdrawn.is_(False),
            VulnerabilityAdvisory.is_rejected.is_(False),
        )
    return q.all()


def query_advisories_by_identifiers(
    db: Session,
    *,
    identifiers: list[str],
    sources: Optional[list[str]] = None,
    include_inactive: bool = True,
) -> list[VulnerabilityAdvisory]:
    """Query cached normalized advisories by canonical CVE/GHSA/OSV/source identifier."""
    clean_ids = sorted({str(i).strip().upper() for i in (identifiers or []) if i and str(i).strip()})
    if not clean_ids:
        return []
    matched: list[VulnerabilityAdvisory] = []
    seen_ids: set[str] = set()
    lower_sources = [s.lower() for s in sources] if sources else None
    for i in range(0, len(clean_ids), 100):
        chunk = clean_ids[i : i + 100]
        q = db.query(VulnerabilityAdvisory).filter(
            or_(
                VulnerabilityAdvisory.cve_id.in_(chunk),
                VulnerabilityAdvisory.ghsa_id.in_(chunk),
                VulnerabilityAdvisory.osv_id.in_(chunk),
                VulnerabilityAdvisory.source_advisory_id.in_(chunk),
            )
        )
        if lower_sources:
            q = q.filter(VulnerabilityAdvisory.source.in_(lower_sources))
        if not include_inactive:
            q = q.filter(
                VulnerabilityAdvisory.advisory_status == "ACTIVE",
                VulnerabilityAdvisory.is_withdrawn.is_(False),
                VulnerabilityAdvisory.is_rejected.is_(False),
            )
        for row in q.all():
            if row.id not in seen_ids:
                seen_ids.add(row.id)
                matched.append(row)
    return matched


def get_targeted_checks_map(
    db: Session,
    *,
    sources: list[str],
    identifiers: list[str],
) -> dict[tuple[str, str], IntelligenceTargetedCheck]:
    """Return latest cached targeted-lookup status rows keyed by (source, UPPER_IDENTIFIER)."""
    clean_srcs = sorted({s.strip().lower() for s in (sources or []) if s and s.strip()})
    clean_ids = sorted({str(i).strip().upper() for i in (identifiers or []) if i and str(i).strip()})
    if not clean_srcs or not clean_ids:
        return {}
    out: dict[tuple[str, str], IntelligenceTargetedCheck] = {}
    for i in range(0, len(clean_ids), 100):
        chunk = clean_ids[i : i + 100]
        rows = (
            db.query(IntelligenceTargetedCheck)
            .filter(
                IntelligenceTargetedCheck.source.in_(clean_srcs),
                IntelligenceTargetedCheck.identifier.in_(chunk),
            )
            .all()
        )
        for row in rows:
            out[(row.source.lower(), row.identifier.upper())] = row
    return out


def record_targeted_check_results(db: Session, entries: list[dict]) -> int:
    """Atomically upsert targeted per-(source, identifier) revalidation results safely under concurrency."""
    if not entries:
        return 0
    now = _naive_utc_now()
    deduped: dict[tuple[str, str], dict] = {}
    for item in entries:
        src = str(item.get("source") or "").strip().lower()
        ident = str(item.get("identifier") or "").strip().upper()
        status = str(item.get("check_status") or "").strip().upper()
        if not src or not ident or status not in ("FOUND", "NOT_FOUND", "ERROR"):
            continue
        deduped[(src, ident)] = {
            "source": src,
            "identifier": ident,
            "check_status": status,
            "last_checked_at": _norm_naive_dt(item.get("last_checked_at")) or now,
            "source_updated_at": _norm_naive_dt(item.get("source_updated_at")),
            "detail": str(item.get("detail"))[:300] if item.get("detail") else None,
        }
    if not deduped:
        return 0

    ins_builder = _dialect_insert(db, IntelligenceTargetedCheck)
    saved = 0
    for (src, ident) in sorted(deduped):
        vals = deduped[(src, ident)]
        row_id = _deterministic_id("tch", src, ident)
        if ins_builder is not None:
            stmt = ins_builder.values(
                id=row_id,
                source=src,
                identifier=ident,
                check_status=vals["check_status"],
                last_checked_at=vals["last_checked_at"],
                source_updated_at=vals["source_updated_at"],
                detail=vals["detail"],
            )
            # Atomic dialect ON CONFLICT DO UPDATE prevents duplicate-key IntegrityErrors across concurrent workers
            # and never overwrites a previously known source_updated_at with empty error/not-found metadata.
            stmt = stmt.on_conflict_do_update(
                index_elements=["source", "identifier"],
                set_={
                    "check_status": stmt.excluded.check_status,
                    "last_checked_at": stmt.excluded.last_checked_at,
                    "source_updated_at": func.coalesce(
                        stmt.excluded.source_updated_at,
                        IntelligenceTargetedCheck.source_updated_at,
                    ),
                    "detail": stmt.excluded.detail,
                },
            )
            try:
                with db.begin_nested():
                    db.execute(stmt)
            except IntegrityError:
                # On PostgreSQL concurrent initial inserts, pkey(id) may conflict before uq_targeted_check_source_id;
                # once the concurrent winner commits, re-executing ON CONFLICT DO UPDATE updates cleanly.
                with db.begin_nested():
                    db.execute(stmt)
            saved += 1
            continue

        # Fallback for other SQL dialects using savepoint recovery
        existing = (
            db.query(IntelligenceTargetedCheck)
            .filter(
                IntelligenceTargetedCheck.source == src,
                IntelligenceTargetedCheck.identifier == ident,
            )
            .first()
        )
        if existing:
            existing.check_status = vals["check_status"]
            existing.last_checked_at = vals["last_checked_at"]
            if vals["source_updated_at"] is not None:
                existing.source_updated_at = vals["source_updated_at"]
            existing.detail = vals["detail"]
            saved += 1
        else:
            try:
                with db.begin_nested():
                    db.add(
                        IntelligenceTargetedCheck(
                            id=row_id,
                            source=src,
                            identifier=ident,
                            check_status=vals["check_status"],
                            last_checked_at=vals["last_checked_at"],
                            source_updated_at=vals["source_updated_at"],
                            detail=vals["detail"],
                        )
                    )
                    db.flush()
            except IntegrityError:
                raced = (
                    db.query(IntelligenceTargetedCheck)
                    .filter(
                        IntelligenceTargetedCheck.source == src,
                        IntelligenceTargetedCheck.identifier == ident,
                    )
                    .first()
                )
                if not raced:
                    raise
                raced.check_status = vals["check_status"]
                raced.last_checked_at = vals["last_checked_at"]
                if vals["source_updated_at"] is not None:
                    raced.source_updated_at = vals["source_updated_at"]
                raced.detail = vals["detail"]
            saved += 1
    db.commit()
    return saved


def get_active_kev_map(db: Session, cve_ids: Optional[list[str]] = None) -> dict[str, dict]:
    """Lookup active CISA KEV metadata keyed strictly by CVE ID."""
    q = db.query(VulnerabilityAdvisory).filter(
        VulnerabilityAdvisory.source == "cisa_kev",
        VulnerabilityAdvisory.is_kev.is_(True),
        VulnerabilityAdvisory.advisory_status == "ACTIVE",
    )
    if cve_ids is not None:
        normalized = sorted({c.strip().upper() for c in cve_ids if c and isinstance(c, str)})
        if not normalized:
            return {}
        q = q.filter(VulnerabilityAdvisory.cve_id.in_(normalized))
    rows = q.all()
    return {
        (r.cve_id or r.source_advisory_id).upper(): (r.kev_metadata or {"cve_id": r.cve_id})
        for r in rows
        if r.cve_id or r.source_advisory_id
    }

