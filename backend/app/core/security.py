"""Security utilities: Argon2id password hashing, token hashing, RBAC, and fail-closed auth."""
import hashlib
import hmac
import logging
import secrets
import uuid
from datetime import datetime, timezone
from typing import Optional

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.base import get_db

logger = logging.getLogger(__name__)

bearer_scheme = HTTPBearer(
    auto_error=False,
    description="DB-backed Bearer session token (`sct_...`) or organization API key (`sck_...`).",
)
api_key_header = APIKeyHeader(
    name=settings.API_KEY_HEADER,
    auto_error=False,
    description="Organization-scoped API key sent in X-API-Key.",
)

# Argon2id (OWASP recommended parameters: 64 MiB memory, 3 iterations, 4 lanes)
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

VALID_ROLES = {"admin", "analyst", "viewer"}


def generate_id(prefix: str = "") -> str:
    """Generate a unique ID with optional prefix."""
    uid = uuid.uuid4().hex[:12]
    return f"{prefix}_{uid}" if prefix else uid


def compute_sha256(content: bytes) -> str:
    """Compute SHA-256 hash of content."""
    return hashlib.sha256(content).hexdigest()


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(timezone.utc)


def ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    """Normalize naive datetimes (e.g., from SQLite) to UTC-aware datetimes."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id with a unique random salt."""
    if not password:
        raise ValueError("Password cannot be empty")
    return _password_hasher.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash in constant time."""
    if not plain_password or not password_hash:
        return False
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    """Check whether an existing Argon2id hash should be upgraded."""
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except Exception:
        return True


def validate_password_strength(password: str) -> None:
    """Enforce baseline password complexity for new/updated accounts."""
    if len(password) < 12:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "WEAK_PASSWORD", "message": "Password must be at least 12 characters long."},
        )
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    if not (has_upper and has_lower and has_digit):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "code": "WEAK_PASSWORD",
                "message": "Password must include uppercase, lowercase, and numeric characters.",
            },
        )


# Precomputed dummy Argon2id hash for constant-time missing-user login timing
_DUMMY_ARGON2_HASH = _password_hasher.hash("DummyTimingProtection!2026")


def verify_dummy_password() -> None:
    """Execute a dummy Argon2id verify to normalize timing on unknown usernames."""
    verify_password("wrong-password", _DUMMY_ARGON2_HASH)


def hash_token(raw_token: str) -> str:
    """Compute a keyed HMAC-SHA256 digest (or SHA-256 fallback in dev) for token storage."""
    secret = (settings.SECRET_KEY or "").strip()
    if secret:
        return hmac.new(secret.encode("utf-8"), raw_token.encode("utf-8"), hashlib.sha256).hexdigest()
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def get_client_ip(request: Request) -> str:
    """Extract client IP using explicit trusted-proxy chain handling (never blindly trust leftmost spoofed XFF)."""
    peer_ip = request.client.host if request.client else "127.0.0.1"
    if settings.TRUST_PROXY_HEADERS:
        forwarded_for = request.headers.get("X-Forwarded-For")
        if forwarded_for:
            hops = [h.strip() for h in forwarded_for.split(",") if h.strip()]
            if hops:
                trusted_nets = _parse_trusted_proxy_networks(getattr(settings, "TRUSTED_PROXY_NETWORKS", None))
                # Walk right-to-left peeling off explicitly trusted proxy hops (or peer_ip itself)
                for candidate in reversed(hops):
                    if _is_trusted_proxy_ip(candidate, peer_ip, trusted_nets):
                        continue
                    return candidate
                return hops[-1]
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip.strip()
    return peer_ip


def _parse_trusted_proxy_networks(raw_list: Optional[list[str]]) -> list:
    import ipaddress

    nets = []
    for entry in raw_list or []:
        try:
            nets.append(ipaddress.ip_network(str(entry).strip(), strict=False))
        except ValueError:
            continue
    return nets


def _is_trusted_proxy_ip(candidate: str, peer_ip: str, trusted_nets: list) -> bool:
    import ipaddress

    if candidate == peer_ip:
        return True
    if not trusted_nets:
        return False
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return any(ip_obj in net for net in trusted_nets)


def _authenticate_api_key(raw_key: str, db: Session) -> Optional[dict]:
    """Validate an API key against DB-backed, organization-scoped ApiKey records."""
    if not raw_key:
        return None

    from app.db import repositories as repo

    key_record = repo.get_active_api_key_by_hash(db, hash_token(raw_key))
    if not key_record:
        return None

    exp = ensure_utc(key_record.expires_at)
    if exp and utc_now() > exp:
        return None

    role = (key_record.role or "").strip().lower()
    if role not in VALID_ROLES:
        return None

    # Throttle last_used_at updates to reduce write amplification / SQLite lock contention (ISS-36)
    now = utc_now()
    prev_used = ensure_utc(key_record.last_used_at)
    if prev_used is None or (now - prev_used).total_seconds() >= 60:
        key_record.last_used_at = now
        try:
            db.commit()
        except Exception:
            db.rollback()

    org = repo.get_organization(db, key_record.organization_id)
    return {
        "id": key_record.id,
        "username": f"apikey:{key_record.name}",
        "name": key_record.name,
        "role": role,
        "organization_id": key_record.organization_id,
        "organization": org.name if org else "Default Organization",
        "auth_type": "api_key",
    }


async def validate_api_key(
    api_key: Optional[str] = Security(api_key_header),
    db: Session = Depends(get_db),
) -> dict:
    """Fail-closed API key validation dependency."""
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Missing required API key header (X-API-Key)"},
        )
    principal = _authenticate_api_key(api_key.strip(), db)
    if not principal:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_API_KEY", "message": "Invalid or expired API key"},
            headers={"WWW-Authenticate": "APIKey"},
        )
    return principal


def get_current_principal(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
    x_api_key: Optional[str] = Security(api_key_header),
    db: Session = Depends(get_db),
) -> dict:
    """Fail-closed authentication dependency accepting DB session Bearer tokens or valid API keys."""
    from app.db import repositories as repo

    bearer_token: Optional[str] = None
    if credentials and (credentials.scheme or "").lower() == "bearer":
        bearer_token = (credentials.credentials or "").strip() or None

    if not bearer_token and not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Missing authentication credentials"},
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Reject ambiguous dual-credential requests cleanly (ISS-36)
    if bearer_token and x_api_key:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "CONFLICTING_AUTH_HEADERS",
                "message": "Provide either Authorization Bearer token or X-API-Key, not both.",
            },
        )

    # API key path (via X-API-Key header or Bearer sck_...)
    if x_api_key:
        principal = _authenticate_api_key(x_api_key.strip(), db)
        if not principal:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "INVALID_API_KEY", "message": "Invalid or expired API key"},
                headers={"WWW-Authenticate": "Bearer"},
            )
        return principal

    if bearer_token and bearer_token.startswith("sck_"):
        principal = _authenticate_api_key(bearer_token, db)
        if not principal:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "INVALID_API_KEY", "message": "Invalid or expired API key"},
                headers={"WWW-Authenticate": "Bearer"},
            )
        return principal

    # DB-backed user session token
    if not bearer_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Missing authentication credentials"},
            headers={"WWW-Authenticate": "Bearer"},
        )

    session_row = repo.get_active_session_by_token_hash(db, hash_token(bearer_token))
    if not session_row:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_TOKEN", "message": "Session expired or invalid token"},
            headers={"WWW-Authenticate": "Bearer"},
        )

    expires_at = ensure_utc(session_row.expires_at)
    if expires_at and utc_now() > expires_at:
        repo.revoke_session_by_token_hash(db, session_row.token_hash)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "TOKEN_EXPIRED", "message": "Session token has expired"},
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = repo.get_user_by_id(db, session_row.user_id)
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_TOKEN", "message": "User account disabled or missing"},
            headers={"WWW-Authenticate": "Bearer"},
        )

    org = repo.get_organization(db, user.organization_id)
    return {
        "id": user.id,
        "username": user.username,
        "name": user.name,
        "role": user.role,
        "organization_id": user.organization_id,
        "organization": org.name if org else "Default Organization",
        "auth_type": "session",
    }


def require_roles(*allowed_roles: str):
    """Build a FastAPI dependency enforcing RBAC roles."""
    allowed = {r.lower() for r in allowed_roles}

    def _checker(principal: dict = Depends(get_current_principal)) -> dict:
        role = (principal.get("role") or "").lower()
        if role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "FORBIDDEN",
                    "message": f"Role '{role or 'unknown'}' lacks permission for this action",
                },
            )
        return principal

    return _checker


def assert_org_access(principal: dict, resource_org_id: Optional[str]) -> None:
    """Verify tenant/organization ownership of a resource (fails closed on missing org_id — ISS-36)."""
    user_org = principal.get("organization_id")
    if not user_org or not resource_org_id or user_org != resource_org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "FORBIDDEN",
                "message": "Access denied: resource belongs to a different organization",
            },
        )


def get_authorized_project(db: Session, project_id: str, principal: dict):
    """Fetch a project and enforce organization ownership."""
    from app.db import repositories as repo

    project = repo.get_project(db, project_id)
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "PROJECT_NOT_FOUND", "message": f"Project {project_id} not found"},
        )
    assert_org_access(principal, project.organization_id)
    return project


def assert_project_active(project) -> None:
    """Reject mutations and new scans on archived projects."""
    if getattr(project, "archived_at", None) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "PROJECT_ARCHIVED",
                "message": "Project is archived. Restore the project before modifying it or starting new scans.",
            },
        )


def get_authorized_active_project(db: Session, project_id: str, principal: dict):
    """Fetch a project, enforce organization ownership, and verify it is active (not archived)."""
    project = get_authorized_project(db, project_id, principal)
    assert_project_active(project)
    return project


def get_authorized_scan(db: Session, scan_id: str, principal: dict):
    """Fetch a scan and enforce organization ownership via its parent project."""
    from app.db import repositories as repo

    scan = repo.get_scan(db, scan_id)
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "SCAN_NOT_FOUND", "message": f"Scan {scan_id} not found"},
        )
    project = get_authorized_project(db, scan.project_id, principal)
    return scan, project


def sanitize_filename(filename: str) -> str:
    """Sanitize a filename to prevent path traversal across Windows and Linux."""
    clean = filename.replace("\\", "/")
    clean = clean.split("/")[-1]
    safe = "".join(c for c in clean if c.isalnum() or c in ".-_")
    while ".." in safe:
        safe = safe.replace("..", "")
    return safe or "unnamed"
