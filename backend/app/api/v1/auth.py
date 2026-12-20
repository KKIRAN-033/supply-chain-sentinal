"""Authentication, DB-backed Session Management, and RBAC User/API-Key Administration API."""
import logging
import secrets
from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import (
    VALID_ROLES,
    get_client_ip,
    get_current_principal,
    hash_password,
    hash_token,
    password_needs_rehash,
    require_roles,
    utc_now,
    validate_password_strength,
    verify_dummy_password,
    verify_password,
)
from app.db import repositories as repo
from app.db.base import get_db

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=255, description="Email or username")
    password: str = Field(..., min_length=1, max_length=255, description="Account password")


class BootstrapAdminRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=255)
    name: str = Field(default="Security Administrator", min_length=2, max_length=120)
    password: str = Field(..., min_length=12, max_length=255)
    bootstrap_token: Optional[str] = Field(default=None, max_length=255)


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=255)
    name: str = Field(..., min_length=2, max_length=120)
    role: str = Field(default="analyst")
    password: str = Field(..., min_length=12, max_length=255)


class UserUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    role: Optional[str] = None
    is_active: Optional[bool] = None


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=255)
    new_password: str = Field(..., min_length=12, max_length=255)


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    role: str = Field(default="analyst")
    expires_in_days: int = Field(default=90, ge=1, le=3650)


class UserProfile(BaseModel):
    id: str
    username: str
    name: str
    role: str
    organization_id: str
    organization: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserProfile


def bootstrap_admin_from_env(db: Session) -> Optional[str]:
    """Optionally initialize the first admin account from env vars when DB has zero users."""
    if repo.count_users(db) > 0:
        return None
    username = (settings.BOOTSTRAP_ADMIN_USERNAME or "").strip().lower()
    password = settings.BOOTSTRAP_ADMIN_PASSWORD or ""
    if not username or not password:
        return None
    if len(password) < 12 or not (
        any(c.isupper() for c in password)
        and any(c.islower() for c in password)
        and any(c.isdigit() for c in password)
    ):
        logger.warning(
            "SCS_BOOTSTRAP_ADMIN_PASSWORD ignored because it does not meet complexity rules (12+ chars, upper, lower, digit)."
        )
        return None

    org = repo.ensure_default_organization(db)
    user = repo.bootstrap_create_initial_admin(
        db=db,
        organization_id=org.id,
        username=username,
        name="Security Lead Admin",
        password_hash=hash_password(password),
        provisioned_via="env",
    )
    if not user:
        return None

    repo.save_audit_event(
        db,
        action="admin_bootstrapped_from_env",
        resource_type="user",
        resource_id=user.id,
        details={"username": user.username},
        org_id=org.id,
        user_id=user.id,
    )
    logger.info(f"Bootstrapped initial admin account from environment: {user.username}")
    return user.id


def _issue_session_for_user(db: Session, user, ip: str, user_agent: Optional[str]) -> tuple[str, int]:
    token = f"sct_{secrets.token_urlsafe(32)}"
    expires_in = settings.SESSION_TTL_SECONDS
    expires_at = utc_now() + timedelta(seconds=expires_in)
    repo.create_user_session(
        db=db,
        user_id=user.id,
        token_hash=hash_token(token),
        expires_at=expires_at,
        ip_address=ip,
        user_agent=user_agent,
    )
    return token, expires_in


def _check_brute_force(
    db: Session,
    ip: str,
    username: Optional[str] = None,
    *,
    action: str = "login",
) -> None:
    ip_failures = repo.count_recent_failed_logins(db, ip_address=ip, window_seconds=60)
    if ip_failures >= settings.LOGIN_MAX_FAILURES_PER_MINUTE:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "BRUTE_FORCE_LOCKOUT",
                "message": "Too many failed attempts. Please wait 60 seconds before retrying.",
            },
            headers={"Retry-After": "60"},
        )
    if username:
        acct_ip_failures = repo.count_recent_failed_logins(
            db, ip_address=ip, username=username, window_seconds=60
        )
        # Distributed account throttle uses a higher threshold to resist trivial permanent lockout DoS
        acct_global_failures = repo.count_recent_failed_logins_for_username(
            db, username=username, window_seconds=300
        )
        global_cap = max(settings.LOGIN_MAX_FAILURES_PER_MINUTE * 3, 25)
        if acct_ip_failures >= settings.LOGIN_MAX_FAILURES_PER_MINUTE or acct_global_failures >= global_cap:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={
                    "code": "BRUTE_FORCE_LOCKOUT",
                    "message": "Too many failed attempts. Please wait before retrying.",
                },
                headers={"Retry-After": "60"},
            )


@router.get("/status")
def auth_status(db: Session = Depends(get_db)):
    """Return initialization status without revealing credentials or user identities."""
    user_count = repo.count_users(db)
    is_prod = (settings.ENVIRONMENT or "").lower() == "production"
    expected_token = (settings.BOOTSTRAP_TOKEN or "").strip()
    token_configured = len(expected_token) >= 24
    allow_public = bool(settings.ALLOW_PUBLIC_BOOTSTRAP) and not is_prod
    can_bootstrap = user_count == 0 and (token_configured or allow_public)
    return {
        "initialized": user_count > 0,
        "bootstrap_required": can_bootstrap,
        "bootstrap_token_required": token_configured or not allow_public,
    }


@router.post("/bootstrap", response_model=LoginResponse, status_code=201)
def bootstrap_initial_admin(
    req: BootstrapAdminRequest,
    request: Request,
    x_bootstrap_token: Optional[str] = Header(None, alias="X-Bootstrap-Token"),
    db: Session = Depends(get_db),
):
    """One-time initial admin creation guarded by SCS_BOOTSTRAP_TOKEN (or explicit dev public flag)."""
    ip = get_client_ip(request)
    _check_brute_force(db, ip)

    is_prod = (settings.ENVIRONMENT or "").lower() == "production"
    expected_token = (settings.BOOTSTRAP_TOKEN or "").strip()
    allow_public = bool(settings.ALLOW_PUBLIC_BOOTSTRAP) and not is_prod

    if expected_token:
        if len(expected_token) < 24:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"code": "BOOTSTRAP_MISCONFIGURED", "message": "Bootstrap provisioning token is too weak."},
            )
        provided = (x_bootstrap_token or req.bootstrap_token or "").strip()
        if not provided or not secrets.compare_digest(provided, expected_token):
            repo.record_login_attempt(db, ip, req.username.strip().lower(), succeeded=False)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "INVALID_BOOTSTRAP_TOKEN", "message": "Valid one-time bootstrap provisioning token required."},
            )
        provisioned_via = "token"
    elif allow_public:
        provisioned_via = "dev_public"
    else:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "BOOTSTRAP_DISABLED", "message": "Public admin bootstrap is disabled."},
        )

    if repo.count_users(db) > 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "ALREADY_INITIALIZED", "message": "Platform already has registered users."},
        )

    validate_password_strength(req.password)
    pw_hash = hash_password(req.password)
    org = repo.ensure_default_organization(db)

    user = repo.bootstrap_create_initial_admin(
        db=db,
        organization_id=org.id,
        username=req.username.strip().lower(),
        name=req.name.strip(),
        password_hash=pw_hash,
        provisioned_via=provisioned_via,
    )
    if not user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "ALREADY_INITIALIZED", "message": "Platform already has registered users."},
        )

    token, expires_in = _issue_session_for_user(db, user, ip, request.headers.get("User-Agent"))
    repo.save_audit_event(
        db,
        action="user_bootstrapped",
        resource_type="user",
        resource_id=user.id,
        details={"username": user.username, "role": "admin", "ip": ip, "via": provisioned_via},
        org_id=org.id,
        user_id=user.id,
    )

    return LoginResponse(
        access_token=token,
        token_type="bearer",
        expires_in=expires_in,
        user=UserProfile(
            id=user.id,
            username=user.username,
            name=user.name,
            role=user.role,
            organization_id=org.id,
            organization=org.name,
        ),
    )


@router.post("/login", response_model=LoginResponse)
def login(req: LoginRequest, request: Request, db: Session = Depends(get_db)):
    """Authenticate user against DB with Argon2id verification and issue a DB-backed session token."""
    ip = get_client_ip(request)
    username_clean = req.username.strip().lower()
    _check_brute_force(db, ip, username=username_clean)

    user = repo.get_user_by_username(db, username_clean)

    if not user or not user.is_active:
        verify_dummy_password()
        repo.record_login_attempt(db, ip, username_clean, succeeded=False)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_CREDENTIALS", "message": "Invalid username or password"},
        )

    if not verify_password(req.password, user.password_hash):
        repo.record_login_attempt(db, ip, username_clean, succeeded=False)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_CREDENTIALS", "message": "Invalid username or password"},
        )

    # Transparently upgrade password hash if Argon2id cost parameters increased
    if password_needs_rehash(user.password_hash):
        repo.update_user(db, user, password_hash=hash_password(req.password))

    repo.update_user(db, user, last_login_at=utc_now())
    # Clear ONLY this (ip, username) pair — never reset failures targeting other accounts (ISS-27)
    repo.clear_failed_logins(db, ip, username=username_clean)
    repo.record_login_attempt(db, ip, username_clean, succeeded=True)

    token, expires_in = _issue_session_for_user(db, user, ip, request.headers.get("User-Agent"))
    org = repo.get_organization(db, user.organization_id)

    repo.save_audit_event(
        db,
        action="user_login",
        resource_type="auth",
        resource_id=user.id,
        details={"username": user.username, "ip": ip, "role": user.role},
        org_id=user.organization_id,
        user_id=user.id,
    )

    return LoginResponse(
        access_token=token,
        token_type="bearer",
        expires_in=expires_in,
        user=UserProfile(
            id=user.id,
            username=user.username,
            name=user.name,
            role=user.role,
            organization_id=user.organization_id,
            organization=org.name if org else "Default Organization",
        ),
    )


@router.get("/me", response_model=UserProfile)
def get_current_user_profile(principal: dict = Depends(get_current_principal)):
    """Return currently authenticated user or API-key principal profile."""
    return UserProfile(
        id=principal["id"],
        username=principal["username"],
        name=principal["name"],
        role=principal["role"],
        organization_id=principal["organization_id"],
        organization=principal.get("organization", "Default Organization"),
    )


@router.post("/logout")
def logout(
    request: Request,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Revoke current bearer session token in database (API keys must be revoked via DELETE /auth/api-keys)."""
    if principal.get("auth_type") != "session":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "INVALID_AUTH_TYPE",
                "message": "API keys cannot be logged out; revoke them via DELETE /api/v1/auth/api-keys/{key_id}.",
            },
        )
    auth_header = request.headers.get("Authorization") or ""
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            repo.revoke_session_by_token_hash(db, hash_token(token))
    repo.save_audit_event(
        db,
        action="user_logout",
        resource_type="auth",
        resource_id=principal["id"],
        details={"username": principal["username"]},
        org_id=principal["organization_id"],
        user_id=principal["id"],
    )
    return {"status": "logged_out", "message": "Session terminated successfully"}


@router.post("/change-password")
def change_password(
    req: ChangePasswordRequest,
    request: Request,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Allow an authenticated session user to rotate their own password (throttled & no reuse)."""
    if principal.get("auth_type") != "session":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "INVALID_AUTH_TYPE", "message": "API keys cannot change user passwords."},
        )
    ip = get_client_ip(request)
    pw_bucket = f"pwchange:{principal['id']}"
    _check_brute_force(db, ip, username=pw_bucket, action="change_password")

    user = repo.get_user_by_id(db, principal["id"])
    if not user or not verify_password(req.current_password, user.password_hash):
        repo.record_login_attempt(db, ip, pw_bucket, succeeded=False)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_CREDENTIALS", "message": "Current password is incorrect."},
        )
    if req.new_password == req.current_password:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "PASSWORD_REUSE", "message": "New password must differ from current password."},
        )
    validate_password_strength(req.new_password)
    repo.clear_failed_logins(db, ip, username=pw_bucket)
    repo.update_user(db, user, password_hash=hash_password(req.new_password))
    repo.revoke_all_user_sessions(db, user.id)
    repo.save_audit_event(
        db,
        action="password_changed",
        resource_type="user",
        resource_id=user.id,
        details={"username": user.username},
        org_id=user.organization_id,
        user_id=user.id,
    )
    return {"status": "password_updated", "message": "Password rotated and existing sessions revoked."}


@router.get("/users")
def list_org_users(
    principal: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """List users in the admin's organization."""
    users = repo.list_users(db, organization_id=principal["organization_id"])
    return [
        {
            "id": u.id,
            "username": u.username,
            "name": u.name,
            "role": u.role,
            "organization_id": u.organization_id,
            "is_active": u.is_active,
            "created_at": str(u.created_at),
            "last_login_at": str(u.last_login_at) if u.last_login_at else None,
        }
        for u in users
    ]


@router.post("/users", status_code=201)
def create_org_user(
    req: UserCreateRequest,
    principal: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """Create a new user in the admin's organization with Argon2id password hashing."""
    role_clean = req.role.strip().lower()
    if role_clean not in VALID_ROLES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "INVALID_ROLE", "message": f"Role must be one of {sorted(VALID_ROLES)}"},
        )
    username_clean = req.username.strip().lower()
    if repo.get_user_by_username(db, username_clean):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "USER_EXISTS", "message": f"Username '{username_clean}' already exists."},
        )

    validate_password_strength(req.password)
    user = repo.create_user(
        db=db,
        organization_id=principal["organization_id"],
        username=username_clean,
        name=req.name.strip(),
        role=role_clean,
        password_hash=hash_password(req.password),
    )
    repo.save_audit_event(
        db,
        action="user_created",
        resource_type="user",
        resource_id=user.id,
        details={"username": user.username, "role": user.role},
        org_id=principal["organization_id"],
        user_id=principal["id"],
    )
    return {
        "id": user.id,
        "username": user.username,
        "name": user.name,
        "role": user.role,
        "organization_id": user.organization_id,
        "is_active": user.is_active,
    }


@router.patch("/users/{user_id}")
def update_org_user(
    user_id: str,
    req: UserUpdateRequest,
    principal: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """Update role, name, or active status for a user in the admin's organization."""
    target = repo.get_user_by_id(db, user_id)
    if not target or target.organization_id != principal["organization_id"]:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "USER_NOT_FOUND", "message": "User not found"},
        )
    updates = {}
    if req.name is not None:
        updates["name"] = req.name.strip()
    if req.role is not None:
        role_clean = req.role.strip().lower()
        if role_clean not in VALID_ROLES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail={"code": "INVALID_ROLE", "message": f"Role must be one of {sorted(VALID_ROLES)}"},
            )
        if target.id == principal["id"] and target.role == "admin" and role_clean != "admin":
            org_admins = [
                u
                for u in repo.list_users(db, organization_id=principal["organization_id"])
                if u.is_active and u.role == "admin"
            ]
            if len(org_admins) <= 1:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={
                        "code": "LAST_ADMIN_FORBIDDEN",
                        "message": "Cannot demote the last active admin in the organization.",
                    },
                )
        updates["role"] = role_clean
    if req.is_active is not None:
        if target.id == principal["id"] and not req.is_active:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "SELF_DISABLE_FORBIDDEN", "message": "Cannot disable your own active admin account."},
            )
        updates["is_active"] = req.is_active

    if updates:
        repo.update_user(db, target, **updates)
        if updates.get("is_active") is False or "role" in updates:
            repo.revoke_all_user_sessions(db, target.id)
        repo.save_audit_event(
            db,
            action="user_updated",
            resource_type="user",
            resource_id=target.id,
            details=updates,
            org_id=principal["organization_id"],
            user_id=principal["id"],
        )

    return {
        "id": target.id,
        "username": target.username,
        "name": target.name,
        "role": target.role,
        "organization_id": target.organization_id,
        "is_active": target.is_active,
    }


@router.get("/api-keys")
def list_org_api_keys(
    principal: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """List API keys belonging to the admin's organization (without exposing raw secrets)."""
    keys = repo.list_api_keys(db, principal["organization_id"])
    return [
        {
            "id": k.id,
            "name": k.name,
            "key_prefix": k.key_prefix,
            "role": k.role,
            "is_active": k.is_active,
            "expires_at": str(k.expires_at) if k.expires_at else None,
            "last_used_at": str(k.last_used_at) if k.last_used_at else None,
            "revoked_at": str(k.revoked_at) if k.revoked_at else None,
            "created_at": str(k.created_at),
        }
        for k in keys
    ]


@router.post("/api-keys", status_code=201)
def create_org_api_key(
    req: ApiKeyCreateRequest,
    principal: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """Generate a scoped API key (returned once in plaintext, stored hashed in DB)."""
    role_clean = req.role.strip().lower()
    if role_clean not in VALID_ROLES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "INVALID_ROLE", "message": f"Role must be one of {sorted(VALID_ROLES)}"},
        )
    raw_key = f"sck_{secrets.token_urlsafe(32)}"
    expires_at = utc_now() + timedelta(days=req.expires_in_days) if req.expires_in_days else None
    key_row = repo.create_api_key(
        db=db,
        organization_id=principal["organization_id"],
        created_by=principal["id"],
        name=req.name,
        key_prefix=raw_key[:12],
        key_hash=hash_token(raw_key),
        role=role_clean,
        expires_at=expires_at,
    )
    repo.save_audit_event(
        db,
        action="api_key_created",
        resource_type="api_key",
        resource_id=key_row.id,
        details={"name": key_row.name, "role": key_row.role},
        org_id=principal["organization_id"],
        user_id=principal["id"],
    )
    return {
        "id": key_row.id,
        "name": key_row.name,
        "role": key_row.role,
        "key_prefix": key_row.key_prefix,
        "api_key": raw_key,
        "expires_at": str(key_row.expires_at) if key_row.expires_at else None,
    }


@router.delete("/api-keys/{key_id}")
def revoke_org_api_key(
    key_id: str,
    principal: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """Revoke an organization API key."""
    ok = repo.revoke_api_key(db, key_id, principal["organization_id"])
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "API_KEY_NOT_FOUND", "message": "API key not found"},
        )
    repo.save_audit_event(
        db,
        action="api_key_revoked",
        resource_type="api_key",
        resource_id=key_id,
        org_id=principal["organization_id"],
        user_id=principal["id"],
    )
    return {"status": "revoked", "key_id": key_id}
