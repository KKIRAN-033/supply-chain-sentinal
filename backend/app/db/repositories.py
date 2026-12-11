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

from sqlalchemy import and_, or_, text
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


def _json_fallback_save(collection: str, record_id: str, data: dict):
    """Emergency JSON persistence when database is unavailable."""
    try:
        path = _safe_fallback_path(collection, record_id)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)
        logger.warning(f"JSON fallback write: {collection}/{record_id}")
    except Exception as e:
        logger.error(f"JSON fallback also failed: {e}")


def _json_fallback_read(collection: str, record_id: str) -> Optional[dict]:
    """Read record from emergency JSON persistence when DB read fails."""
    try:
        path = _safe_fallback_path(collection, record_id)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception as e:
        logger.error(f"JSON fallback read failed for {collection}/{record_id}: {e}")
    return None


def _json_fallback_list(collection: str) -> list[dict]:
    """List records from emergency JSON persistence collection."""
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
        logger.error(f"JSON fallback list failed for {collection}: {e}")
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


def count_recent_failed_logins(db: Session, ip_address: str, window_seconds: int = 60) -> int:
    cutoff = utc_now() - timedelta(seconds=window_seconds)
    # Strip tzinfo if SQLite stored naive datetime
    cutoff_naive = cutoff.replace(tzinfo=None)
    return (
        db.query(LoginAttempt.id)
        .filter(
            LoginAttempt.ip_address == ip_address,
            LoginAttempt.succeeded.is_(False),
            LoginAttempt.created_at >= cutoff_naive,
        )
        .count()
    )


def clear_failed_logins(db: Session, ip_address: str) -> None:
    db.query(LoginAttempt).filter(
        LoginAttempt.ip_address == ip_address,
        LoginAttempt.succeeded.is_(False),
    ).delete(synchronize_session=False)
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


def list_projects(db: Session, org_id: str = None) -> list[Project]:
    try:
        q = db.query(Project)
        if org_id:
            q = q.filter(Project.organization_id == org_id)
        return q.order_by(Project.created_at.desc()).all()
    except Exception as e:
        logger.warning(f"DB error listing projects: {e}")
    items = _json_fallback_list("projects")
    if org_id:
        items = [i for i in items if i.get("organization_id") == org_id]
    return [Project(**{k: v for k, v in item.items() if hasattr(Project, k)}) for item in items]


# ---------- Scan ----------

def create_scan(
    db: Session,
    project_id: str,
    input_format: str = None,
    ecosystem: str = None,
    source: str = "upload",
    sbom_hash: str = None,
    created_by: Optional[str] = None,
) -> Scan:
    scan = Scan(
        id=generate_id("scn"),
        project_id=project_id,
        created_by=created_by,
        input_format=input_format,
        input_ecosystem=ecosystem,
        source=source,
        sbom_hash=sbom_hash,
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
        if org_id == "org_default":
            q = q.filter(or_(AuditLog.organization_id == org_id, AuditLog.organization_id.is_(None)))
        else:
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
