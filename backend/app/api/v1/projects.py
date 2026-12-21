"""Project API endpoints with RBAC, organization isolation, and SSRF/path hardening."""
import base64
import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Optional
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, field_validator
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import (
    ensure_utc,
    get_authorized_active_project,
    get_authorized_project,
    get_current_principal,
    require_roles,
)
from app.db import repositories as repo
from app.db.base import get_db

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/projects", tags=["projects"])

_GITHUB_OWNER_REPO_RE = re.compile(
    r"^(?:https?://github\.com/|git@github\.com:)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/\-]+$")
_VALID_ENVS = {"production", "staging", "development"}
_VALID_CRITS = {"critical", "high", "medium", "low"}


class UpstreamManifestError(RuntimeError):
    """Typed upstream GitHub retrieval failure that avoids leaking raw exception details."""

    def __init__(self, code: str, status_code: int, message: str):
        super().__init__(message)
        self.code = code
        self.status_code = status_code
        self.safe_message = message


def _validate_repo_url_value(v: Optional[str]) -> Optional[str]:
    if not v:
        return None
    val = v.strip()
    if not val:
        return None
    lower = val.lower()
    if lower.startswith(("javascript:", "data:", "file:", "vbscript:")):
        raise ValueError("Invalid URL scheme")
    if not (lower.startswith("http://") or lower.startswith("https://") or lower.startswith("git@")):
        raise ValueError("Repository URL must use https://, http://, or git@")
    if lower.startswith(("http://", "https://")) and not re.match(r"^https?://[^\s/]+", val):
        raise ValueError("Repository URL must include a valid host")
    if lower.startswith("git@") and not re.match(r"^git@[^\s:]+:[^\s]+$", val):
        raise ValueError("Repository git@ URL must follow git@host:owner/repo format")
    return val


class ProjectCreateRequest(BaseModel):
    name: str = ""
    repo_url: Optional[str] = None
    environment: str = "production"
    criticality: str = "medium"

    @field_validator("repo_url")
    @classmethod
    def validate_repo_url(cls, v: Optional[str]) -> Optional[str]:
        return _validate_repo_url_value(v)

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, v: str) -> str:
        val = (v or "production").strip().lower()
        if val not in _VALID_ENVS:
            raise ValueError(f"Environment must be one of {sorted(_VALID_ENVS)}")
        return val

    @field_validator("criticality")
    @classmethod
    def validate_criticality(cls, v: str) -> str:
        val = (v or "medium").strip().lower()
        if val not in _VALID_CRITS:
            raise ValueError(f"Criticality must be one of {sorted(_VALID_CRITS)}")
        return val


class ProjectUpdateRequest(BaseModel):
    """Strict partial update schema allowing only name, repo_url, environment, and criticality."""

    model_config = ConfigDict(extra="forbid")

    name: Optional[str] = None
    repo_url: Optional[str] = None
    environment: Optional[str] = None
    criticality: Optional[str] = None

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: Optional[str]) -> str:
        if v is None or not isinstance(v, str):
            raise ValueError("Project name must be a non-empty string")
        cleaned = v.strip()
        if not cleaned or len(cleaned) > 255:
            raise ValueError("Project name must be between 1 and 255 characters")
        return cleaned

    @field_validator("repo_url")
    @classmethod
    def validate_repo_url(cls, v: Optional[str]) -> Optional[str]:
        return _validate_repo_url_value(v)

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, v: Optional[str]) -> str:
        if v is None or not isinstance(v, str):
            raise ValueError(f"Environment must be one of {sorted(_VALID_ENVS)}")
        val = v.strip().lower()
        if val not in _VALID_ENVS:
            raise ValueError(f"Environment must be one of {sorted(_VALID_ENVS)}")
        return val

    @field_validator("criticality")
    @classmethod
    def validate_criticality(cls, v: Optional[str]) -> str:
        if v is None or not isinstance(v, str):
            raise ValueError(f"Criticality must be one of {sorted(_VALID_CRITS)}")
        val = v.strip().lower()
        if val not in _VALID_CRITS:
            raise ValueError(f"Criticality must be one of {sorted(_VALID_CRITS)}")
        return val


def _project_response(project) -> dict:
    archived_at = getattr(project, "archived_at", None)
    return {
        "id": project.id,
        "name": project.name,
        "repo_url": project.repo_url,
        "environment": project.environment,
        "criticality": project.criticality,
        "organization_id": getattr(project, "organization_id", "org_default"),
        "owner_id": getattr(project, "owner_id", None),
        "created_at": str(project.created_at),
        "archived_at": ensure_utc(archived_at).isoformat() if archived_at is not None else None,
    }


def _serialize_project_with_scans(db: Session, project) -> dict:
    p_dict = _project_response(project)
    scans = repo.list_scans(db, project.id)
    p_dict["total_scans"] = len(scans)
    p_dict["scans"] = [
        {
            "id": s.id,
            "status": s.status,
            "overall_score": s.overall_score,
            "risk_level": s.risk_level,
            "confidence": s.confidence,
            "data_quality": s.data_quality,
            "policy_decision": s.policy_decision,
            "total_components": s.total_components,
            "vulnerable_count": s.vulnerable_count,
            "suspicious_count": s.suspicious_count,
            "outdated_count": s.outdated_count,
            "input_format": s.input_format,
            "created_at": str(s.created_at),
        }
        for s in scans
    ]
    if scans:
        p_dict["latest_scan"] = p_dict["scans"][0]
    return p_dict


def _parse_github_repo(repo_url: str) -> tuple[str, str]:
    """Strictly parse owner and repo name from a GitHub URL; reject non-GitHub or malformed URLs."""
    if not repo_url:
        raise HTTPException(status_code=400, detail="Repository URL is required")
    match = _GITHUB_OWNER_REPO_RE.match(repo_url.strip())
    if not match:
        raise HTTPException(status_code=400, detail="Repository URL must be a valid github.com owner/repo URL")
    owner, repo_name = match.group(1), match.group(2)
    if owner in (".", "..") or repo_name in (".", ".."):
        raise HTTPException(status_code=400, detail="Invalid GitHub owner or repository name")
    return owner, repo_name


def _validate_manifest_relpath(path: str) -> str:
    """Validate relative repository file path to prevent traversal or URL injection."""
    clean = (path or "").strip().replace("\\", "/")
    if (
        not clean
        or clean.startswith("/")
        or "\x00" in clean
        or "?" in clean
        or "#" in clean
        or ".." in clean.split("/")
    ):
        raise HTTPException(status_code=400, detail="Invalid manifest file path")
    if not _is_manifest_file(clean):
        raise HTTPException(status_code=400, detail="Requested path is not a supported manifest or SBOM file")
    return clean


def _is_manifest_file(path: str) -> bool:
    base = path.split("/")[-1].lower()
    exact = {
        "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb",
        "poetry.lock", "pipfile", "pipfile.lock", "pyproject.toml",
        "pom.xml", "build.gradle", "build.gradle.kts",
        "go.mod", "go.sum", "cargo.toml", "cargo.lock",
        "composer.json", "composer.lock", "gemfile", "gemfile.lock",
    }
    if base in exact:
        return True
    if "requirements" in base and base.endswith(".txt"):
        return True
    if base.endswith(".lock") or base.endswith(".lockb"):
        return True
    if any(p in base for p in ["sbom", "cyclonedx", "spdx", "bom."]) and base.endswith((".json", ".xml", ".cdx", ".spdx")):
        return True
    return False


def _validate_git_ref(ref: str) -> str:
    """Validate a git commit SHA, branch, or tag ref for safe GitHub API URL construction."""
    clean = (ref or "").strip()
    if (
        not clean
        or len(clean) > 256
        or clean.startswith("/")
        or clean.endswith("/")
        or ".." in clean
        or "//" in clean
        or not _GIT_REF_RE.fullmatch(clean)
    ):
        raise HTTPException(status_code=400, detail="Invalid git commit or ref specifier")
    return clean


def _get_github_headers(*, use_server_token: bool = True) -> tuple[dict[str, str], dict[str, str]]:
    """Resolve GitHub API and raw content headers from central settings.GITHUB_TOKEN (SCS_GITHUB_TOKEN)."""
    api_headers = {"Accept": "application/vnd.github.v3+json"}
    raw_headers: dict[str, str] = {}
    if use_server_token:
        raw_tok = getattr(settings, "GITHUB_TOKEN", None)
        token = raw_tok.strip() if isinstance(raw_tok, str) and raw_tok.strip() else ""
        if token:
            api_headers["Authorization"] = f"Bearer {token}"
            raw_headers["Authorization"] = f"Bearer {token}"
    return api_headers, raw_headers


def _canonical_github_slug(repo_url: Optional[str]) -> Optional[str]:
    if not repo_url:
        return None
    m = _GITHUB_OWNER_REPO_RE.match(repo_url.strip())
    if not m:
        return None
    return f"{m.group(1).lower()}/{m.group(2).lower()}"


def _check_repo_token_authorization(db: Session, repo_url: str, principal: dict) -> bool:
    """Authorize whether server GITHUB_TOKEN may be used for repo_url (ISS-26).

    - Returns True if repo_url matches a project belonging to the caller's organization.
    - Raises 403 if repo_url belongs exclusively to a different organization.
    - Returns False (public unauthenticated fetch only) for unlinked external repos.
    """
    target_slug = _canonical_github_slug(repo_url)
    if not target_slug:
        return False
    org_id = principal.get("organization_id")
    from app.db.models import Project

    candidates = db.query(Project.organization_id, Project.repo_url).filter(Project.repo_url.isnot(None)).all()
    in_caller_org = False
    in_other_org = False
    for p_org, p_url in candidates:
        if _canonical_github_slug(p_url) == target_slug:
            if p_org == org_id:
                in_caller_org = True
            else:
                in_other_org = True
    if in_caller_org:
        return True
    if in_other_org:
        raise HTTPException(
            status_code=403,
            detail={
                "code": "FORBIDDEN",
                "message": "Repository belongs to a different organization.",
            },
        )
    return False


def _detect_format_from_path(path: str) -> str:
    lower = path.lower()
    if lower.endswith("package.json"):
        return "package_json"
    if lower.endswith("package-lock.json"):
        return "package_lock"
    if lower.endswith("yarn.lock"):
        return "yarn_lock"
    if lower.endswith("pnpm-lock.yaml"):
        return "pnpm_lock"
    if "requirements" in lower and lower.endswith(".txt"):
        return "requirements_txt"
    if lower.endswith("poetry.lock"):
        return "poetry_lock"
    if lower.endswith("go.mod"):
        return "go_mod"
    if lower.endswith("cargo.toml"):
        return "cargo_toml"
    if "cyclonedx" in lower or lower.endswith("bom.json"):
        return "cyclonedx"
    if "spdx" in lower:
        return "spdx"
    return "auto"


def _classify_github_http_error(status_code: int, action: str) -> UpstreamManifestError:
    if status_code in (401, 403):
        return UpstreamManifestError(
            "MANIFEST_FETCH_FAILED",
            502,
            f"GitHub authorization or rate-limit failure (HTTP {status_code}) while {action}.",
        )
    if status_code == 429:
        return UpstreamManifestError(
            "MANIFEST_FETCH_FAILED",
            502,
            f"GitHub rate limit exceeded (HTTP 429) while {action}.",
        )
    if status_code == 404:
        return UpstreamManifestError(
            "MANIFEST_FETCH_FAILED",
            502,
            f"Requested repository, commit ref, or manifest file was not found on GitHub while {action}.",
        )
    return UpstreamManifestError(
        "MANIFEST_FETCH_FAILED",
        502,
        f"Upstream GitHub returned HTTP {status_code} while {action}.",
    )


def _fetch_manifests_for_repo_url(
    repo_url: str,
    ref: Optional[str] = None,
    raise_on_error: bool = False,
    use_server_token: bool = True,
) -> list[dict]:
    owner, repo_name = _parse_github_repo(repo_url)
    api_headers, raw_headers = _get_github_headers(use_server_token=use_server_token)
    pinned_ref = _validate_git_ref(ref) if (ref is not None and ref.strip()) else None

    with httpx.Client(timeout=10.0) as client:
        default_branch = "main"
        if pinned_ref is None:
            try:
                repo_resp = client.get(f"https://api.github.com/repos/{owner}/{repo_name}", headers=api_headers)
            except httpx.HTTPError:
                if raise_on_error:
                    raise UpstreamManifestError(
                        "MANIFEST_FETCH_FAILED",
                        502,
                        "Network error or timeout contacting GitHub repository metadata API.",
                    )
                repo_resp = None

            if repo_resp is not None:
                if repo_resp.status_code == 200:
                    default_branch = repo_resp.json().get("default_branch", "main")
                elif raise_on_error:
                    raise _classify_github_http_error(repo_resp.status_code, "fetching repository metadata")

        resolved_ref = pinned_ref or default_branch
        encoded_ref = quote(resolved_ref, safe="")

        try:
            tree_resp = client.get(
                f"https://api.github.com/repos/{owner}/{repo_name}/git/trees/{encoded_ref}?recursive=1",
                headers=api_headers,
            )
        except httpx.HTTPError:
            if raise_on_error:
                raise UpstreamManifestError(
                    "MANIFEST_FETCH_FAILED",
                    502,
                    "Network error or timeout retrieving repository file tree from GitHub.",
                )
            tree_resp = None

        manifests = []
        if tree_resp is not None and tree_resp.status_code == 200:
            tree = tree_resp.json().get("tree", [])
            for item in tree:
                if item.get("type") == "blob":
                    path = item.get("path", "")
                    if any(ignored in path.lower() for ignored in ["node_modules/", "venv/", ".venv/", ".git/", "dist/", "build/"]):
                        continue
                    if _is_manifest_file(path):
                        download_url = f"https://raw.githubusercontent.com/{owner}/{repo_name}/{encoded_ref}/{quote(path, safe='/')}"
                        manifests.append({
                            "name": path,
                            "path": path,
                            "format": _detect_format_from_path(path),
                            "download_url": download_url,
                        })
            return manifests

        if tree_resp is not None and tree_resp.status_code == 409 and pinned_ref is None:
            # GitHub returns 409 Conflict for an initialized empty repository with 0 commits.
            return []

        if raise_on_error:
            if tree_resp is None:
                raise UpstreamManifestError(
                    "MANIFEST_FETCH_FAILED",
                    502,
                    "Failed to query repository file tree on GitHub.",
                )
            raise _classify_github_http_error(tree_resp.status_code, "listing repository manifests")

        probes = [
            "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
            "requirements.txt", "poetry.lock", "pyproject.toml", "uv.lock",
            "frontend/package.json", "frontend/package-lock.json",
            "backend/requirements.txt", "client/package.json", "server/package.json",
            "Cargo.toml", "go.mod", "pom.xml",
        ]
        probe_refs = [pinned_ref] if pinned_ref else list(dict.fromkeys([default_branch, "main", "master"]))

        def check_probe(probe):
            for b in probe_refs:
                raw_url = f"https://raw.githubusercontent.com/{owner}/{repo_name}/{quote(b, safe='')}/{probe}"
                try:
                    r = client.head(raw_url, headers=raw_headers or None, timeout=2.5)
                    if r.status_code == 200:
                        return {
                            "name": probe,
                            "path": probe,
                            "format": _detect_format_from_path(probe),
                            "download_url": raw_url,
                        }
                except Exception:
                    pass
            return None

        with ThreadPoolExecutor(max_workers=10) as ex:
            manifests.extend(filter(None, ex.map(check_probe, probes)))

        return manifests


def _stream_get_limited(client: httpx.Client, url: str, headers: Optional[dict], max_bytes: int):
    """Stream-download response enforcing max_bytes before buffering unbounded bodies (ISS-49)."""
    if hasattr(client, "stream"):
        try:
            cm = client.stream("GET", url, headers=headers)
            if hasattr(cm, "__enter__"):
                with cm as resp:
                    if resp.status_code != 200:
                        return resp.status_code, None
                    cl_header = resp.headers.get("content-length") if getattr(resp, "headers", None) else None
                    if cl_header:
                        try:
                            if int(cl_header) > max_bytes:
                                return 200, "TOO_LARGE"
                        except ValueError:
                            pass
                    chunks = []
                    total = 0
                    for chunk in resp.iter_bytes():
                        total += len(chunk)
                        if total > max_bytes:
                            return 200, "TOO_LARGE"
                        chunks.append(chunk)
                    return 200, b"".join(chunks)
        except NotImplementedError:
            pass
    # Compatibility fallback for mocked httpx.Client objects implementing only .get()
    resp = client.get(url, headers=headers)
    if resp.status_code != 200:
        return resp.status_code, None
    body = resp.content
    if len(body) > max_bytes:
        return 200, "TOO_LARGE"
    return 200, body


def _fetch_manifest_content_for_repo_url(
    repo_url: str,
    path: str,
    ref: Optional[str] = None,
    raise_on_error: bool = False,
    use_server_token: bool = True,
) -> dict:
    owner, repo_name = _parse_github_repo(repo_url)
    clean_path = _validate_manifest_relpath(path)
    api_headers, raw_headers = _get_github_headers(use_server_token=use_server_token)
    pinned_ref = _validate_git_ref(ref) if (ref is not None and ref.strip()) else None
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024

    with httpx.Client(timeout=10.0) as client:
        default_branch = "main"
        if pinned_ref is None:
            try:
                repo_resp = client.get(f"https://api.github.com/repos/{owner}/{repo_name}", headers=api_headers)
                if repo_resp.status_code == 200:
                    default_branch = repo_resp.json().get("default_branch", "main")
            except httpx.HTTPError:
                pass

        candidate_branches = [pinned_ref] if pinned_ref else list(dict.fromkeys([default_branch, "main", "master"]))
        last_error: Optional[UpstreamManifestError] = None
        non_404_error: Optional[UpstreamManifestError] = None

        for b in candidate_branches:
            raw_url = f"https://raw.githubusercontent.com/{owner}/{repo_name}/{quote(b, safe='')}/{quote(clean_path, safe='/')}"
            try:
                status_code, raw_bytes = _stream_get_limited(client, raw_url, raw_headers or None, max_bytes)
                if status_code == 200:
                    if raw_bytes == "TOO_LARGE":
                        if raise_on_error:
                            raise UpstreamManifestError(
                                "MALFORMED_MANIFEST",
                                422,
                                f"Manifest exceeds {settings.MAX_UPLOAD_SIZE_MB}MB limit.",
                            )
                        raise HTTPException(status_code=400, detail="Manifest exceeds maximum upload size")
                    return {
                        "path": clean_path,
                        "format": _detect_format_from_path(clean_path),
                        "content": raw_bytes.decode("utf-8", errors="replace"),
                        "ref": b,
                    }
                if status_code != 404:
                    classified = _classify_github_http_error(status_code, "fetching raw manifest content")
                    last_error = classified
                    non_404_error = classified
            except httpx.HTTPError:
                classified = UpstreamManifestError(
                    "MANIFEST_FETCH_FAILED",
                    502,
                    "Network error or timeout fetching raw manifest content from GitHub.",
                )
                last_error = classified
                non_404_error = classified

        api_url = f"https://api.github.com/repos/{owner}/{repo_name}/contents/{quote(clean_path, safe='/')}"
        api_params = {"ref": pinned_ref} if pinned_ref else None
        try:
            api_resp = client.get(api_url, headers=api_headers, params=api_params)
            if api_resp.status_code == 200:
                data = api_resp.json()
                raw_b64 = data.get("content", "")
                if (not raw_b64 and data.get("size", 0) > max_bytes) or (isinstance(raw_b64, str) and len(raw_b64) > int(max_bytes * 1.4) + 1024):
                    if raise_on_error:
                        raise UpstreamManifestError(
                            "MALFORMED_MANIFEST",
                            422,
                            f"Manifest exceeds {settings.MAX_UPLOAD_SIZE_MB}MB limit.",
                        )
                    raise HTTPException(status_code=400, detail="Manifest exceeds maximum upload size")
                decoded_bytes = base64.b64decode(raw_b64)
                if len(decoded_bytes) > max_bytes:
                    if raise_on_error:
                        raise UpstreamManifestError(
                            "MALFORMED_MANIFEST",
                            422,
                            f"Manifest exceeds {settings.MAX_UPLOAD_SIZE_MB}MB limit.",
                        )
                    raise HTTPException(status_code=400, detail="Manifest exceeds maximum upload size")
                decoded = decoded_bytes.decode("utf-8", errors="replace")
                return {
                    "path": clean_path,
                    "format": _detect_format_from_path(clean_path),
                    "content": decoded,
                    "ref": pinned_ref or default_branch,
                }
            classified = _classify_github_http_error(api_resp.status_code, "fetching manifest via GitHub Contents API")
            last_error = classified
            if api_resp.status_code != 404:
                non_404_error = classified
        except httpx.HTTPError:
            classified = UpstreamManifestError(
                "MANIFEST_FETCH_FAILED",
                502,
                "Network error or timeout querying GitHub Contents API.",
            )
            last_error = classified
            non_404_error = classified

        if raise_on_error:
            raise last_error or UpstreamManifestError(
                "MANIFEST_FETCH_FAILED",
                502,
                "Manifest file could not be retrieved for the requested commit.",
            )
        if non_404_error is not None:
            raise HTTPException(
                status_code=non_404_error.status_code,
                detail={"code": non_404_error.code, "message": non_404_error.safe_message},
            )
        raise HTTPException(status_code=404, detail=f"File {clean_path} not found in repository")


# ==================== Endpoints ====================

@router.post("", status_code=201)
def create_project(
    req: ProjectCreateRequest,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    org_id = principal["organization_id"]
    if not repo.get_organization(db, org_id):
        repo.create_organization(db, principal.get("organization", "Default Organization"), org_id=org_id)

    name = req.name.strip() if req.name else "Project"
    project = repo.create_project(
        db,
        org_id,
        name,
        req.repo_url.strip() if req.repo_url else None,
        req.environment,
        req.criticality,
        owner_id=principal["id"],
    )
    return _project_response(project)


@router.post("/by-repo")
def get_or_create_project_by_repo(
    req: ProjectCreateRequest,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Find existing project by repo_url in caller's organization or create a new one."""
    org_id = principal["organization_id"]
    clean_repo = req.repo_url.strip() if req.repo_url else ""
    if clean_repo:
        projects = repo.list_projects(db, org_id=org_id)
        for p in projects:
            if p.repo_url and p.repo_url.strip().rstrip("/").lower() == clean_repo.rstrip("/").lower():
                return _project_response(p)

    if not repo.get_organization(db, org_id):
        repo.create_organization(db, principal.get("organization", "Default Organization"), org_id=org_id)

    name = req.name
    if not name or name == "New Project":
        name = clean_repo.strip("/").split("/")[-1].replace(".git", "") if clean_repo else "Project"

    project = repo.create_project(
        db,
        org_id,
        name,
        clean_repo or None,
        req.environment,
        req.criticality,
        owner_id=principal["id"],
    )
    return _project_response(project)


@router.get("")
def list_projects(
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    projects = repo.list_projects(db, org_id=principal["organization_id"], archived=False)
    return [_serialize_project_with_scans(db, p) for p in projects]


@router.get("/archived")
def list_archived_projects(
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Return archived projects belonging strictly to the caller's organization."""
    projects = repo.list_projects(db, org_id=principal["organization_id"], archived=True)
    return [_serialize_project_with_scans(db, p) for p in projects]


@router.get("/manifests-from-url")
def get_manifests_from_url(
    repo_url: str,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Fetch manifest/SBOM paths for a validated GitHub repository URL.

    Server GITHUB_TOKEN is attached ONLY when repo_url matches a project owned by caller's organization (ISS-26).
    """
    _parse_github_repo(repo_url)
    use_token = _check_repo_token_authorization(db, repo_url, principal)
    try:
        manifests = _fetch_manifests_for_repo_url(repo_url, raise_on_error=True, use_server_token=use_token)
        return {"repo_url": repo_url, "manifests": manifests}
    except HTTPException:
        raise
    except UpstreamManifestError as exc:
        logger.error("Error fetching manifests for URL (%s)", exc.code)
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.safe_message},
        )
    except Exception as exc:
        logger.error("Error fetching manifests for URL: %s", type(exc).__name__)
        raise HTTPException(
            status_code=502,
            detail={"code": "MANIFEST_FETCH_FAILED", "message": "Failed to fetch repository manifests from GitHub."},
        )


@router.get("/manifest-content-from-url")
def get_manifest_content_from_url(
    repo_url: str,
    path: str,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Fetch raw manifest content for a validated GitHub repository URL and path (ISS-26)."""
    _parse_github_repo(repo_url)
    use_token = _check_repo_token_authorization(db, repo_url, principal)
    return _fetch_manifest_content_for_repo_url(repo_url, path, use_server_token=use_token)


@router.get("/{project_id}")
def get_project(
    project_id: str,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    project = get_authorized_project(db, project_id, principal)
    return _serialize_project_with_scans(db, project)


@router.patch("/{project_id}")
def update_project(
    project_id: str,
    req: ProjectUpdateRequest,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Partially update an active project (name, repo_url, environment, criticality)."""
    project = get_authorized_active_project(db, project_id, principal)

    updates = {
        field: getattr(req, field)
        for field in ("name", "repo_url", "environment", "criticality")
        if field in req.model_fields_set
    }
    if not updates:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "EMPTY_UPDATE",
                "message": "At least one updatable field (name, repo_url, environment, criticality) must be provided.",
            },
        )

    updated = repo.update_project(db, project, updates=updates, actor_user_id=principal["id"])
    if updated is None:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "PROJECT_ARCHIVED",
                "message": "Archived projects cannot be updated. Restore the project first.",
            },
        )
    return _project_response(updated)


@router.delete("/{project_id}")
def archive_project(
    project_id: str,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Soft-archive a project by setting archived_at without deleting any historical data."""
    project = get_authorized_project(db, project_id, principal)
    if getattr(project, "archived_at", None) is not None:
        raise HTTPException(
            status_code=409,
            detail={"code": "PROJECT_ALREADY_ARCHIVED", "message": "Project is already archived."},
        )

    archived = repo.archive_project(db, project, actor_user_id=principal["id"])
    if archived is None:
        raise HTTPException(
            status_code=409,
            detail={"code": "PROJECT_ALREADY_ARCHIVED", "message": "Project is already archived."},
        )
    return {
        "status": "archived",
        "message": f"Project '{archived.name}' archived successfully.",
        "project": _project_response(archived),
    }


@router.post("/{project_id}/restore")
def restore_project(
    project_id: str,
    principal: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Restore a previously archived project by clearing archived_at."""
    project = get_authorized_project(db, project_id, principal)
    if getattr(project, "archived_at", None) is None:
        raise HTTPException(
            status_code=409,
            detail={"code": "PROJECT_NOT_ARCHIVED", "message": "Project is already active and not archived."},
        )

    restored = repo.restore_project(db, project, actor_user_id=principal["id"])
    if restored is None:
        raise HTTPException(
            status_code=409,
            detail={"code": "PROJECT_NOT_ARCHIVED", "message": "Project is already active and not archived."},
        )
    return {
        "status": "restored",
        "message": f"Project '{restored.name}' restored successfully.",
        "project": _project_response(restored),
    }


def _find_local_repo_dir(project_name: str, repo_url: Optional[str] = None) -> Optional[str]:
    if not settings.ENABLE_LOCAL_REPO_DISCOVERY:
        return None
    scratch_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "..", ".."))
    names_to_try = [project_name]
    if repo_url:
        match = re.search(r"github\.com[:/]([^/]+)/([^/\.]+)", repo_url.strip())
        if match:
            names_to_try.append(match.group(2))
        clean_name = repo_url.rstrip("/").split("/")[-1].replace(".git", "")
        names_to_try.append(clean_name)
    for n in names_to_try:
        if n and "/" not in n and "\\" not in n and ".." not in n:
            candidate = os.path.realpath(os.path.join(scratch_dir, n))
            if os.path.commonpath([scratch_dir, candidate]) == scratch_dir and os.path.isdir(candidate):
                return candidate
    return None


def _scan_local_manifests(local_dir: str) -> list[dict]:
    manifests = []
    ignored_dirs = {".git", "node_modules", "venv", ".venv", "dist", "build", ".kilo", ".cursor", ".agent", ".agents", "__pycache__"}
    for root, dirs, files in os.walk(local_dir):
        dirs[:] = [d for d in dirs if d.lower() not in ignored_dirs and not d.startswith(".")]
        for f in files:
            rel = os.path.relpath(os.path.join(root, f), local_dir).replace("\\", "/")
            if _is_manifest_file(rel):
                manifests.append({
                    "name": rel,
                    "path": rel,
                    "format": _detect_format_from_path(rel),
                    "download_url": "",
                })
    return manifests


@router.get("/{project_id}/manifests")
def get_project_manifests(
    project_id: str,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Fetch available manifest files from the project's repository."""
    project = get_authorized_project(db, project_id, principal)

    manifests = []
    local_dir = _find_local_repo_dir(project.name, project.repo_url)
    if local_dir:
        manifests.extend(_scan_local_manifests(local_dir))

    if project.repo_url and not manifests:
        try:
            gh_manifests = _fetch_manifests_for_repo_url(project.repo_url, raise_on_error=True)
            manifests.extend(gh_manifests)
        except HTTPException:
            raise
        except UpstreamManifestError as exc:
            logger.error("Error fetching manifests for project %s (%s)", project_id, exc.code)
            raise HTTPException(
                status_code=exc.status_code,
                detail={"code": exc.code, "message": exc.safe_message},
            )
        except Exception as exc:
            logger.error("Error fetching manifests for project %s: %s", project_id, type(exc).__name__)
            raise HTTPException(
                status_code=502,
                detail={"code": "MANIFEST_FETCH_FAILED", "message": "Failed to fetch repository manifests from GitHub."},
            )

    seen = set()
    deduped = []
    for m in manifests:
        if m["path"] not in seen:
            seen.add(m["path"])
            deduped.append(m)

    return {"manifests": deduped}


@router.get("/{project_id}/manifest-content")
def get_manifest_content(
    project_id: str,
    path: str,
    principal: dict = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Fetch raw content of a manifest file for the authorized project."""
    project = get_authorized_project(db, project_id, principal)
    clean_path = _validate_manifest_relpath(path)

    local_dir = _find_local_repo_dir(project.name, project.repo_url)
    if local_dir:
        real_local = os.path.realpath(local_dir)
        real_target = os.path.realpath(os.path.join(local_dir, clean_path))
        try:
            is_inside = os.path.commonpath([real_local, real_target]) == real_local
        except ValueError:
            is_inside = False

        if is_inside and os.path.isfile(real_target) and _is_manifest_file(real_target):
            try:
                max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
                if os.path.getsize(real_target) > max_bytes:
                    raise HTTPException(
                        status_code=400,
                        detail={"code": "UPLOAD_TOO_LARGE", "message": f"Manifest exceeds {settings.MAX_UPLOAD_SIZE_MB}MB limit."},
                    )
                with open(real_target, "r", encoding="utf-8", errors="replace") as f:
                    return {
                        "path": clean_path,
                        "format": _detect_format_from_path(clean_path),
                        "content": f.read(),
                    }
            except HTTPException:
                raise
            except Exception as exc:
                logger.warning("Failed to read local manifest %s: %s", clean_path, type(exc).__name__)

    if project.repo_url:
        return _fetch_manifest_content_for_repo_url(project.repo_url, clean_path)

    raise HTTPException(status_code=404, detail=f"Manifest file {clean_path} not found")
